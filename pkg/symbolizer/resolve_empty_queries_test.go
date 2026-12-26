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

package symbolizer

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type fakeCorrelationResolver struct {
	called bool
	resp   []StackItemResponse
}

func (f *fakeCorrelationResolver) Resolve(_ Task, _ []StackItemQuery, _ []StackItemResponse) ([]StackItemResponse, error) {
	f.called = true
	return f.resp, nil
}
func (f *fakeCorrelationResolver) GetEbpfReplacements() map[string]any { return nil }
func (f *fakeCorrelationResolver) IsPruningNeeded() bool               { return false }
func (f *fakeCorrelationResolver) PruneOldObjects(time.Time, time.Duration) {}
func (f *fakeCorrelationResolver) Close()                              {}

func TestResolve_InvokesResolverWhenStackQueriesEmptyButCorrelationIDSet(t *testing.T) {
	want := []StackItemResponse{{Found: true, Symbol: "com.acme.Order.handle"}}
	r := &fakeCorrelationResolver{resp: want}
	s := &Symbolizer{resolvers: []ResolverInstance{r}}

	// No correlation ID and no stackQueries -> short-circuit.
	got, err := s.Resolve(Task{}, nil)
	require.NoError(t, err)
	assert.Nil(t, got)
	assert.False(t, r.called)

	// Non-zero CorrelationID with empty stackQueries -> MUST still invoke resolver (e.g. HotSpot without FP).
	got, err = s.Resolve(Task{CorrelationID: 42}, nil)
	require.NoError(t, err)
	assert.True(t, r.called)
	assert.Equal(t, want, got)
}
