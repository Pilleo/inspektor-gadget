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

package ebpfoperator

import (
	"fmt"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/stretchr/testify/assert"

	"github.com/inspektor-gadget/inspektor-gadget/pkg/symbolizer"
)

func programReferencingMap(progType ebpf.ProgramType, mapName string) *ebpf.ProgramSpec {
	inst := asm.LoadMapPtr(asm.R1, 0).WithReference(mapName)
	return &ebpf.ProgramSpec{
		Type: progType,
		Instructions: asm.Instructions{
			inst,
			asm.Return(),
		},
	}
}

func TestMatchOtelTailCallMap(t *testing.T) {
	t.Run("TracePoint matches otel_tc_tp", func(t *testing.T) {
		programs := map[string]*ebpf.ProgramSpec{
			"ig_open_x": programReferencingMap(ebpf.TracePoint, symbolizer.OtelTailCallForTracepointMapName),
		}
		var warnings []string
		matched := matchOtelTailCallMap(programs, symbolizer.OtelTailCallForTracepointMapName, ebpf.TracePoint, func(format string, args ...any) {
			warnings = append(warnings, fmt.Sprintf(format, args...))
		})
		assert.True(t, matched)
		assert.Empty(t, warnings)
	})

	t.Run("RawTracepoint does not match otel_tc_tp", func(t *testing.T) {
		programs := map[string]*ebpf.ProgramSpec{
			"ig_raw_tp": programReferencingMap(ebpf.RawTracepoint, symbolizer.OtelTailCallForTracepointMapName),
		}
		var warnings []string
		matched := matchOtelTailCallMap(programs, symbolizer.OtelTailCallForTracepointMapName, ebpf.TracePoint, func(format string, args ...any) {
			warnings = append(warnings, fmt.Sprintf(format, args...))
		})
		assert.False(t, matched)
		assert.Len(t, warnings, 1)
	})
}
