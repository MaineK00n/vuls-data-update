package cvrf_test

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"path"
	"path/filepath"
	"strings"
	"testing"

	"github.com/MaineK00n/vuls-data-update/pkg/fetch/fortinet/cvrf"
	utiltest "github.com/MaineK00n/vuls-data-update/pkg/fetch/util/test"
)

func TestFetch(t *testing.T) {
	tests := []struct {
		name     string
		args     []string
		hasError bool
		// wantErr, if set, is a part of the error's message.
		wantErr string
	}{
		{
			name: "happy path",
			args: []string{"FG-IR-13-008", "FG-IR-23-392"},
		},
		{
			name:     "404 not found",
			args:     []string{"FG-IR-12-001"},
			hasError: true,
		},
		{
			// A bot check of about 2.4 KB: only its start is quoted.
			name:     "text/html",
			args:     []string{"FG-IR-24-259"},
			hasError: true,
			wantErr:  `unexpected media type "text/html". response body, cut to 512 bytes: "<html>\n<head></head>\n<body>\n<script`,
		},
		{
			// A page shorter than that is quoted whole.
			name:     "text/html, short",
			args:     []string{"FG-IR-24-260"},
			hasError: true,
			wantErr:  `unexpected media type "text/html". response body: "<html><body>Forbidden</body></html>"`,
		},
		{
			// One byte more than is quoted: the quote ends after 512.
			name:     "text/html, 513 bytes",
			args:     []string{"FG-IR-24-262"},
			hasError: true,
			wantErr:  fmt.Sprintf("response body, cut to 512 bytes: %q", strings.Repeat("a", 512)),
		},
		{
			// Exactly as much as is quoted: the whole body, not cut.
			name:     "text/html, 512 bytes",
			args:     []string{"FG-IR-24-263"},
			hasError: true,
			wantErr:  fmt.Sprintf("response body: %q", strings.Repeat("a", 512)),
		},
		{
			// A page cut off within the 513 bytes that are read fails on
			// reading it, not on its media type with whatever was read.
			name:     "text/html, cut off",
			args:     []string{"FG-IR-24-261"},
			hasError: true,
			wantErr:  `read the body of media type "text/html": unexpected EOF`,
		},
		{
			// A real advisory, with its ID intact and its title emptied: CVRF
			// requires one, so this is not a document to write.
			name:     "no DocumentTitle",
			args:     []string{"FG-IR-23-999"},
			hasError: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ts := httptest.NewTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch path.Base(r.URL.Path) {
				case "FG-IR-24-259":
					w.Header().Set("Content-Type", "text/html")
					w.WriteHeader(http.StatusOK)
					if _, err := fmt.Fprintf(w, "%s", `<html>
<head></head>
<body>
<script type=\"text/javascript\">
eval(function(p,a,c,k,e,d){e=function(c){return(c<a?'':e(parseInt(c/a)))+((c=c%a)>35?String.fromCharCode(c+29):c.toString(36))};if(!''.replace(/^/,String)){while(c--)d[e(c)]=k[c]||e(c);k=[function(e){return d[e]}];e=function(){return'\\\\w+'};c=1};while(c--)if(k[c])p=p.replace(new RegExp('\\\\b'+e(c)+'\\\\b','g'),k[c]);return p}('1r Y=\"a+/=\";Q d(X){1r 13=\"\";1r y,z,A=\"\";1r I,J,K,L=\"\";1r U=0;X=X.15(/[^9-u-1w-8\\+\\/\\=]/S,\"\");E{I=Y.W(X.x(U++));J=Y.W(X.x(U++));K=Y.W(X.x(U++));L=Y.W(X.x(U++));y=(I<<2)|(J>>5);z=((J&1)<<5)|(K>>2);A=((K&4)<<6)|L;13=13+n.P(y);V(K!=7){13=13+n.P(z);}V(L!=7){13=13+n.P(A);}y=z=A=\"\";I=J=K=L=\"\";}1t(U<X.Z);17 1p(13);}1r 1c=\"D\";1r 1e= \"e=\";1r 1f= \"l=\";1r 1g= \"k=\";1r 1h= \"1s\";1r 1i= \"f=\";1r 1j= \"j=\";1r 1k= \"m=\";Q p(){1r 1v;V(1n s!=\\'1o\\'){1v=10 s();17 1v;}H V(1n b!=\\'1o\\'){1r v=[\"h.r\",\"h.r.4.0\",\"g.q\"];M(1r U=0;U<v.Z;U++){1m{1v=10 b(v[U]);}w(G){C;}17 1v;}}}Q t(G){V(1v.14==5){V(1v.1b==3){F.12();F.1u(1v.16);F.B();}}}1r 1v=p();V(1v){1v.11=t;1r 1q=\"N\";1q+=\"?\"+1c+\"=\"+d(1h);1v.12(\"i\",1q,1l);1v.1a(\"c-o\", \"1d/T\");1r 19=\"R=\"+\"O\";1v.18(19);}',62,95,'0|15|2|200|3|4|6|64|9|A|ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789|ActiveXObject|Content|GFLTTQCMLIMVOBER|M0JERkQzMEFCOTZCMUVFODgxQkUyNDg3NzYyNzNCRTU|MEEzNDJFNTkxMjQwNkE0MTRBRTQ1RUYwQ0Y2NDlEMzM|Microsoft|Msxml2|POST|QUY0OTE1RDI1NTRFQTY2NUVEQ0U3MUFBODE1OTA2QjA|QkRGQUVFQkVENjQ3MjIwNzE5OUNBODU4M0JDRDlEMjg|RDY2NDM4MDhBRDRBRUNBQTM4QUJFQTY3RjA3RTg4REM|RjYyRjc3NkJCMTlDMDFEMkYwMDRGQjIxNEZFMjAzMkE|String|Type|UAIEADJCSXKVXQNH|XMLHTTP|XMLHttp|XMLHttpRequest|XYBTRDHFLTBDWFWU|Za|aVersions|catch|charAt|chr1|chr2|chr3|close|continue|cookiesession8341|do|document|e|else|enc1|enc2|enc3|enc4|for|/psirt/cvrf/FG-IR-24-259|R0VUIC9wc2lydC9jdnJmL0ZHLUlSLTE2LTAwOSBIVFRQLzEuMQ0KaG9zdDogd3d3LmZvcnRpZ3VhcmQuY29tDQpjb25uZWN0aW9uOiBrZWVwLWFsaXZlDQphY2NlcHQtZW5jb2Rpbmc6IGd6aXANCnVzZXItYWdlbnQ6IEdvLWh0dHAtY2xpZW50LzIuMA0KY29udGVudC1sZW5ndGg6IDANCg0K|fromCharCode|function|fwb_dat|g|html|i|if|indexOf|input|keyStr|length|new|onreadystatechange|open|output|readyState|replace|responseText|return|send|send_data|setRequestHeader|status|str1|text|tmevtre0|tmevtre1|tmevtre2|tmevtre3|tmevtre4|tmevtre5|tmevtre6|true|try|typeof|undefined|unescape|url|var|MUVBOUMzMzVEODA3Nzc0MzQ1QUU3QzAyRkUzRDRBOTI=|while|write|xhr|z0'.split('|'),0,{}))</script>
</body>
</html>
`); err != nil {
						t.Errorf("unexpected error: %v", err)
					}
				case "FG-IR-24-260":
					w.Header().Set("Content-Type", "text/html")
					w.WriteHeader(http.StatusOK)
					if _, err := fmt.Fprint(w, "<html><body>Forbidden</body></html>"); err != nil {
						t.Errorf("unexpected error: %v", err)
					}
				case "FG-IR-24-262":
					w.Header().Set("Content-Type", "text/html")
					w.WriteHeader(http.StatusOK)
					if _, err := fmt.Fprint(w, strings.Repeat("a", 512)+"b"); err != nil {
						t.Errorf("unexpected error: %v", err)
					}
				case "FG-IR-24-263":
					w.Header().Set("Content-Type", "text/html")
					w.WriteHeader(http.StatusOK)
					if _, err := fmt.Fprint(w, strings.Repeat("a", 512)); err != nil {
						t.Errorf("unexpected error: %v", err)
					}
				case "FG-IR-24-261":
					// A tenth of the body it announces, and then the
					// connection is gone.
					w.Header().Set("Content-Type", "text/html")
					w.Header().Set("Content-Length", "1000")
					w.WriteHeader(http.StatusOK)
					if _, err := fmt.Fprint(w, strings.Repeat("x", 100)); err != nil {
						t.Errorf("unexpected error: %v", err)
					}
					if err := http.NewResponseController(w).Flush(); err != nil {
						t.Errorf("unexpected error: %v", err)
					}
					panic(http.ErrAbortHandler)
				default:
					http.ServeFile(w, r, filepath.Join("testdata", "fixtures", fmt.Sprintf("%s.xml", path.Base(r.URL.Path))))
				}
			}))
			dir := t.TempDir()
			err := cvrf.Fetch(tt.args, cvrf.WithHTTPClient(ts.Client()), cvrf.WithDir(dir), cvrf.WithRetry(0), cvrf.WithConcurrency(1), cvrf.WithWait(0))
			if tt.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tt.wantErr)) {
				t.Errorf("Fetch() error = %v, want it to contain %q", err, tt.wantErr)
			}
			switch {
			case err != nil && !tt.hasError:
				t.Error("unexpected error:", err)
			case err == nil && tt.hasError:
				t.Error("expected error has not occurred")
			case err != nil && tt.hasError:
				// error was expected and occurred, test passed
				return
			default:
				if err := utiltest.Diff(filepath.Join("testdata", "golden"), dir); err != nil {
					t.Error("unexpected error:", err)
				}
			}
		})
	}
}
