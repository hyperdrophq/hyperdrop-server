package ddns

import (
	"reflect"
	"sort"
	"strings"
	"testing"
)

// The previous release rewrites the whole free-name file at every heartbeat
// and drops any key it does not know, so nothing a rollback must keep may
// live here. An old address and its token are in the forwards file
// (internal/forward), which that release never opens. refused may be lost:
// the registry refuses the token again at the next update.
func TestStateFileKeysArePinned(t *testing.T) {
	want := []string{
		"addressRefusedAt", "approved", "cancelled", "connectivity", "custom", "customLastProbe",
		"disconnected", "enrollment", "lastError", "lastIP", "lastProbe", "lastUpdate",
		"managedFailures", "name", "pending", "refused", "retryAt", "serverID", "token", "verifiedIP",
	}
	var got []string
	typ := reflect.TypeOf(State{})
	for i := 0; i < typ.NumField(); i++ {
		name, _, _ := strings.Cut(typ.Field(i).Tag.Get("json"), ",")
		got = append(got, name)
	}
	sort.Strings(got)
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("the free-name file's keys are\n%v\nwant\n%v\nA new key is lost when the previous release writes the file.", got, want)
	}
}
