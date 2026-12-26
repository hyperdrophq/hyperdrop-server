package links

import "testing"

func TestALinkIsReadForTheShareOrFileItNames(t *testing.T) {
	const id, short, key = "abcdefghijkmnopq", "abcdefghij", "abcdefghijkmnopqrstuvw"
	for link, want := range map[string]ShareLink{
		"https://share.example.com/share/" + id:                                                   {ID: id},
		"http://192.168.1.5:8081/share/" + short:                                                  {ID: short},
		"share.example.com/share/" + id:                                                           {ID: id},
		"  https://files.share.example.com/view/" + id + "/3f2b8c1e-0000-4000-8000-000000000000 ": {ID: id},
		"https://share.example.com/download/" + id + "/3f2b8c1e-0000-4000-8000-000000000000":      {ID: id},
		"https://share.example.com/zip/" + id + "?x=1#top":                                        {ID: id},
		"https://share.example.com/site/" + id + "/index.html":                                    {ID: id},
		"https://share.example.com/receive/" + id:                                                 {ID: id},
		"https://share.example.com/app/shares/" + id:                                              {ID: id},
		"https://share.example.com/app/shared/" + id:                                              {ID: id},
		"https://share.example.com/app/inboxes/" + id:                                             {ID: id},
		"https://share.example.com/f/" + key:                                                      {FileKey: key},
		"https://share.example.com/f/" + key + "/download":                                        {FileKey: key},
	} {
		if got, ok := ParseShareLink(link); !ok || got != want {
			t.Errorf("ParseShareLink(%q) = %+v, %v; want %+v", link, got, ok, want)
		}
	}
	for _, words := range []string{
		"", "report", "docs/report.pdf", "a/b", "share/" + id, "/share/" + id,
		"https://share.example.com/", "https://share.example.com/share/", "https://share.example.com/share/not an id",
		"https://share.example.com/share/../admin", "https://share.example.com/api/shares/" + id,
		"ftp://share.example.com/share/" + id, "https://share.example.com/f/tooshort",
		"report https://share.example.com/share/" + id, "https://share.example.com/app/admin/" + id,
	} {
		if got, ok := ParseShareLink(words); ok {
			t.Errorf("ParseShareLink(%q) read a link: %+v", words, got)
		}
	}
}
