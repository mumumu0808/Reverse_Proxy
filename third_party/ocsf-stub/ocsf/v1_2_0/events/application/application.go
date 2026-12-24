// Package application 只声明 Coraza 用到的 WebResourcesActivity 字段。
package application

import "github.com/valllabh/ocsf-schema-golang/ocsf/v1_2_0/objects"

type WebResourcesActivity struct {
	ActivityId                            int32
	ActivityName, CategoryName, ClassName string
	CategoryUid, ClassUid                 int32
	Time                                  int64
	ActionId                              int32
	Action                                string
	Metadata                              *objects.Metadata
	TypeUid                               int32
	Enrichments                           []*objects.Enrichment
	HttpRequest                           *objects.HttpRequest
	HttpResponse                          *objects.HttpResponse
	SrcEndpoint, DstEndpoint              *objects.NetworkEndpoint
	WebResources                          []*objects.WebResource
	Message                               string
	TimezoneOffset                        int32
	Severity                              string
	SeverityId                            int32
	StartTime                             int64
	TypeName                              string
	Observables                           []*objects.Observable
}
