// Copyright 2026 The Inspektor Gadget authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package otel

import (
	"errors"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/ebpf-profiler/libpf"

	"github.com/inspektor-gadget/inspektor-gadget/pkg/symbolizer"
)

type fakeTrampolineInserter struct {
	insertCalls atomic.Int32
	closeCalls  atomic.Int32
}

func (f *fakeTrampolineInserter) InsertInto(_ *ebpf.Map, _ uint32) error {
	f.insertCalls.Add(1)
	return nil
}

func (f *fakeTrampolineInserter) Close() error {
	f.closeCalls.Add(1)
	return nil
}

func TestLazyTracepointTarget_RegistersOnceAndCaches(t *testing.T) {
	var registerCalls atomic.Int32
	fake := &fakeTrampolineInserter{}

	probe := &collectTrampolineProbe{
		registerTracept: func() (trampolineInserter, error) {
			registerCalls.Add(1)
			return fake, nil
		},
	}
	target := &lazyTracepointTarget{probe: probe}

	assert.Equal(t, int32(0), registerCalls.Load(), "should not register before first InsertInto")

	require.NoError(t, target.InsertInto(nil, 0))
	require.NoError(t, target.InsertInto(nil, 0))

	assert.Equal(t, int32(1), registerCalls.Load(), "should register exactly once and cache")
	assert.Equal(t, int32(2), fake.insertCalls.Load(), "should forward both InsertInto calls")

	require.NoError(t, probe.Unload())
	assert.Equal(t, int32(1), fake.closeCalls.Load(), "Unload should close cached tracepoint trampoline")
}

func TestLazyTracepointTarget_FailsAfterUnloadWithoutRegistering(t *testing.T) {
	var registerCalls atomic.Int32
	probe := &collectTrampolineProbe{
		registerTracept: func() (trampolineInserter, error) {
			registerCalls.Add(1)
			return &fakeTrampolineInserter{}, nil
		},
	}
	target := &lazyTracepointTarget{probe: probe}

	require.NoError(t, probe.Unload())
	err := target.InsertInto(nil, 0)
	require.Error(t, err)
	assert.Equal(t, int32(0), registerCalls.Load(), "should not register after Unload")
}

func TestLazyTracepointTarget_RegisterError(t *testing.T) {
	sentinel := errors.New("boom")
	var registerCalls atomic.Int32
	probe := &collectTrampolineProbe{
		registerTracept: func() (trampolineInserter, error) {
			registerCalls.Add(1)
			return nil, sentinel
		},
	}
	target := &lazyTracepointTarget{probe: probe}

	err := target.InsertInto(nil, 0)
	require.ErrorIs(t, err, sentinel)
	assert.Equal(t, int32(1), registerCalls.Load())
}

func TestLazyTracepointTarget_ConcurrentInsertInto(t *testing.T) {
	var registerCalls atomic.Int32
	fake := &fakeTrampolineInserter{}

	probe := &collectTrampolineProbe{
		registerTracept: func() (trampolineInserter, error) {
			registerCalls.Add(1)
			return fake, nil
		},
	}
	target := &lazyTracepointTarget{probe: probe}

	const goroutines = 8
	var wg sync.WaitGroup
	wg.Add(goroutines)
	for range goroutines {
		go func() {
			defer wg.Done()
			assert.NoError(t, target.InsertInto(nil, 0))
		}()
	}
	wg.Wait()

	assert.Equal(t, int32(1), registerCalls.Load(), "concurrent InsertInto calls must register once")
	assert.Equal(t, int32(goroutines), fake.insertCalls.Load())
	require.NoError(t, probe.Unload())
}

func mappingFrame(fileName string, addr libpf.AddressOrLineno) libpf.Frame {
	file := libpf.NewFrameMappingFile(libpf.FrameMappingFileData{FileName: libpf.Intern(fileName)})
	return libpf.Frame{
		Type:            libpf.NativeFrame,
		AddressOrLineno: addr,
		Mapping:         libpf.NewFrameMapping(libpf.FrameMappingData{File: file}),
	}
}

func TestResolve(t *testing.T) {
	tests := []struct {
		name      string
		frames    func() libpf.Frames
		native    []symbolizer.StackItemResponse
		want      []symbolizer.StackItemResponse
		wantInPlc []symbolizer.StackItemResponse
	}{
		{
			name:   "longer otel stack replaces native",
			frames: func() libpf.Frames { return makeFrames("java.App.main", "java.App.work", "java.App.leaf") },
			native: []symbolizer.StackItemResponse{{Found: false, Symbol: "native_placeholder"}},
			want: []symbolizer.StackItemResponse{
				{Found: true, Symbol: "java.App.main"},
				{Found: true, Symbol: "java.App.work"},
				{Found: true, Symbol: "java.App.leaf"},
			},
		},
		{
			name:   "shorter otel stack replaces native without trailing garbage",
			frames: func() libpf.Frames { return makeFrames("java.App.main", "java.App.leaf") },
			native: []symbolizer.StackItemResponse{
				{Found: true, Symbol: "old_native_0"},
				{Found: true, Symbol: "old_native_1"},
				{Found: true, Symbol: "trailing_garbage"},
			},
			want: []symbolizer.StackItemResponse{
				{Found: true, Symbol: "java.App.main"},
				{Found: true, Symbol: "java.App.leaf"},
			},
		},
		{
			name:   "partial otel stack marks unresolved frame Found to prevent FP splice",
			frames: func() libpf.Frames { return makeFrames("java.App.main", "") },
			native: []symbolizer.StackItemResponse{
				{Found: false, Symbol: "native_0"},
				{Found: false, Symbol: "native_1"},
			},
			want: []symbolizer.StackItemResponse{
				{Found: true, Symbol: "java.App.main"},
				{Found: true, Symbol: "[unknown]"},
			},
		},
		{
			name: "native mapping-only short stack lets symtab/debuginfod run",
			frames: func() libpf.Frames {
				var fs libpf.Frames
				f := mappingFrame("app.bin", 0x1234)
				fs.Append(&f)
				return fs
			},
			native: []symbolizer.StackItemResponse{
				{Found: false, Symbol: ""},
				{Found: true, Symbol: "existing"},
			},
			want: nil,
			wantInPlc: []symbolizer.StackItemResponse{
				{Found: true, Symbol: "app.bin+0x1234"},
				{Found: true, Symbol: "existing"},
			},
		},
		{
			name: "native mapping-only longer stack replaces native",
			frames: func() libpf.Frames {
				var fs libpf.Frames
				f1 := mappingFrame("app.bin", 0x100)
				f2 := mappingFrame("libc.so", 0x200)
				fs.Append(&f1)
				fs.Append(&f2)
				return fs
			},
			native: []symbolizer.StackItemResponse{{Found: false, Symbol: "native_0"}},
			want: []symbolizer.StackItemResponse{
				{Found: true, Symbol: "app.bin+0x100"},
				{Found: true, Symbol: "libc.so+0x200"},
			},
		},
		{
			name:   "empty or unresolved stack returns nil",
			frames: func() libpf.Frames { return makeFrames("", "") },
			native: []symbolizer.StackItemResponse{{Found: true, Symbol: "native_0"}},
			want:   nil,
		},
		{
			name: "kernel and error frames only return nil",
			frames: func() libpf.Frames {
				var fs libpf.Frames
				k := libpf.Frame{Type: libpf.KernelFrame, FunctionName: libpf.Intern("do_syscall_64")}
				e := libpf.Frame{Type: libpf.UnknownFrame.Error()}
				fs.Append(&k)
				fs.Append(&e)
				return fs
			},
			native: []symbolizer.StackItemResponse{{Found: true, Symbol: "native_0"}},
			want:   nil,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			o := newTestInstance()
			o.correlationMap[1] = tc.frames()
			orig := append([]symbolizer.StackItemResponse(nil), tc.native...)

			got, err := o.Resolve(symbolizer.Task{CorrelationID: 1}, nil, tc.native)
			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
			if tc.wantInPlc != nil {
				assert.Equal(t, tc.wantInPlc, tc.native)
			} else {
				assert.Equal(t, orig, tc.native, "stackResponses must not be mutated")
			}
		})
	}
}
