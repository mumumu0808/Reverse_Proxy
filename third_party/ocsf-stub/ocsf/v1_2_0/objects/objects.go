// Package objects 只声明 Coraza 用到的 OCSF 对象字段。
package objects

type HttpHeader struct{ Name, Value string }

type WebResource struct{ UrlString string }

type Enrichment struct{ Data, Name, Value string }

type Observable struct {
	Name, Type string
	TypeId     int32
	Value      string
}

type Product struct{ VendorName string }

type Metadata struct {
	CorrelationUid, EventCode, LogLevel, LogName, LogProvider, LogVersion string
	LoggedTime                                                            int64
	Product                                                               *Product
	Version                                                               string
}

type Url struct{ UrlString string }

type HttpRequest struct {
	Version, Args, HttpMethod, Uid string
	Url                            *Url
	HttpHeaders                    []*HttpHeader
	Length                         int32
	UserAgent, Referrer            string
	XForwardedFor                  []string
}

type HttpResponse struct {
	Code        int32
	HttpHeaders []*HttpHeader
}

type NetworkEndpoint struct {
	Ip   string
	Port int32
}
