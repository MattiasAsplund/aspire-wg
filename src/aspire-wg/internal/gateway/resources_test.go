package gateway

import (
	"context"
	"reflect"
	"testing"

	"aspirewg/internal/wgconf"
)

func TestTheListingDescribesTheResourcesOfTheConsumersRelayOnly(t *testing.T) {
	l := newLab(t)
	ep := func(port int) wgconf.Endpoint { return wgconf.Endpoint{Port: port, Scheme: "http"} }
	// 5999 is described but not announced: it must not be offered.
	mine := []wgconf.Resource{{Name: "web", Type: "Executable", State: "Running", Endpoints: []wgconf.Endpoint{ep(5000), ep(5999)}}, {Name: "job", State: "Finished"}}
	if _, err := l.store.SetShared(l.dev, l.a, []int{5000}, mine); err != nil {
		t.Fatal(err)
	}
	if _, err := l.store.SetShared(l.otherDev, l.b, []int{6000}, []wgconf.Resource{{Name: "secret-of-b"}}); err != nil {
		t.Fatal(err)
	}
	got, err := Fetch(context.Background(), l.client(l.biz), "http://relay")
	if err != nil {
		t.Fatal(err)
	}
	want := []Shared{
		{Server: "dev", Address: l.dev, Resource: wgconf.Resource{Name: "web", Type: "Executable", State: "Running", Endpoints: []wgconf.Endpoint{ep(5000)}}},
		{Server: "dev", Address: l.dev, Resource: wgconf.Resource{Name: "job", State: "Finished"}},
	}
	if !reflect.DeepEqual(got.Resources, want) {
		t.Errorf("got %+v\nwant %+v", got.Resources, want)
	}
	// Describing a port grants nothing.
	if c, err := l.connect(l.biz, l.dev, 5999); err == nil {
		c.Close()
		t.Error("opened a port that was only described")
	}
}
