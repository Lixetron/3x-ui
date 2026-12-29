package runtime

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/mhsanaei/3x-ui/v3/internal/database/model"
	"github.com/mhsanaei/3x-ui/v3/internal/util/wirecodec"
	"github.com/mhsanaei/3x-ui/v3/internal/util/wirecodec/nodepb"
)

func TestUpdateInboundCarriesTheRosterScope(t *testing.T) {
	for _, protobuf := range []bool{false, true} {
		t.Run("protobuf="+strconv.FormatBool(protobuf), func(t *testing.T) {
			var body []byte
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if strings.Contains(r.URL.Path, "/inbounds/update/") {
					body, _ = io.ReadAll(r.Body)
				}
				w.Header().Set("Content-Type", "application/json")
				if protobuf {
					w.Header().Set(wirecodec.CapsHeader, wirecodec.CapProtobuf)
				}
				if strings.HasSuffix(r.URL.Path, "/inbounds/catalog") || strings.HasSuffix(r.URL.Path, "/inbounds/list") {
					_, _ = w.Write([]byte(`{"success":true,"obj":[{"id":5,"tag":"in-443"}]}`))
					return
				}
				_, _ = w.Write([]byte(`{"success":true}`))
			}))
			defer srv.Close()
			u, _ := url.Parse(srv.URL)
			port, _ := strconv.Atoi(u.Port())
			remote := NewRemote(&model.Node{
				Id: 1, Scheme: "http", Address: u.Hostname(), Port: port, BasePath: "/", ApiToken: "tok",
				AllowPrivateAddress: true, TlsVerifyMode: "verify",
			}, nil)
			if protobuf {
				remote.recordCaps(http.Header{wirecodec.CapsHeader: []string{wirecodec.CapProtobuf}})
			}
			ib := &model.Inbound{Tag: "in-443", Protocol: model.VLESS, Port: 443, Settings: `{"clients":[]}`}
			plain := InboundWireFingerprint(ib, 1)
			ib.RosterScoped, ib.RemovedClients = true, []string{"a@x", "b@x"}
			ib.RemovedStamps, ib.RemovedAt = []int64{1750000000123, 0}, []int64{time.Now().Add(-time.Hour).UnixMilli(), 0}
			if got := InboundWireFingerprint(ib, 1); got != plain {
				t.Fatal("the roster scope changed the wire fingerprint")
			}

			if err := remote.UpdateInbound(context.Background(), ib, ib); err != nil {
				t.Fatalf("UpdateInbound: %v", err)
			}

			var got model.Inbound
			if protobuf {
				var req nodepb.InboundConfigPushRequest
				if err := proto.Unmarshal(body, &req); err != nil {
					t.Fatalf("decode protobuf push: %v", err)
				}
				InboundConfigPushFromProto(&req, &got)
			} else {
				form, err := url.ParseQuery(string(body))
				if err != nil {
					t.Fatalf("decode form push: %v", err)
				}
				got.RosterScoped = form.Get("rosterScoped") == "true"
				got.RemovedClients = form["removedClients"]
				got.RemovedStamps, got.RemovedAgo = integers(t, form["removedStamps"]), integers(t, form["removedAgo"])
			}
			if !got.RosterScoped || !reflect.DeepEqual(got.RemovedClients, []string{"a@x", "b@x"}) {
				t.Fatalf("pushed scope = %v %q", got.RosterScoped, got.RemovedClients)
			}
			if !reflect.DeepEqual(got.RemovedStamps, []int64{1750000000123, 0}) || len(got.RemovedAgo) != 2 ||
				got.RemovedAgo[0] < time.Hour.Milliseconds() || got.RemovedAgo[0] > 2*time.Hour.Milliseconds() || got.RemovedAgo[1] < 1750000000123 {
				t.Fatalf("removed clients were made at %d and removed %d ms ago", got.RemovedStamps, got.RemovedAgo)
			}
		})
	}
}

func integers(t *testing.T, values []string) []int64 {
	t.Helper()
	out := make([]int64, len(values))
	for i, value := range values {
		n, err := strconv.ParseInt(value, 10, 64)
		if err != nil {
			t.Fatal(err)
		}
		out[i] = n
	}
	return out
}
