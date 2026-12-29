// Package mcpshare keeps the local and remote MCP descriptions and results
// consistent without loading content or trying to guess the recipient's device.
package mcpshare

import (
	"path"
	"slices"
	"strings"
)

const (
	Choice = "Choose one presentation. For an HTML page use entry, never media, even with videos. For a file list use files:true alone, even with index.html. " +
		"For one video omit presentation flags. For multiple videos or photos default to media:true for a browser gallery. "
	ServerGallery = "A server folder gallery requires at least one photo, video or audio file. A single unsupported media type such as HEIC or QuickTime video causes refusal. No codec checks or conversion. Offer files:true for a listing. "
	Reply         = "Include both view_url and download_url as links when enabled. Omit disabled links. "
	Preview       = "On iPhone, open pages and galleries in Safari. Quick Look previews a file and may leave JavaScript-dependent HTML blank. " +
		"For native preview prefer a standalone H.264 MP4 with AAC audio. Offer alternatives without replacing requested HTML. Report playback only where tested. "
	Video = "For HTML video, use relative paths to included clips, e.g. <video controls playsinline src=\"clip.mp4\"></video>. " +
		"Keep a static clip list and links usable without JavaScript. Avoid base64 video and script-only sources unless required. Test tap-to-play and seeking on view_url in the target browser. "
	Links = "Label view_url by what it opens. Label download_url as the original file or a ZIP (automatic for multiple files). Use file_link for a requested individual clip. "
)

// Presentation describes the share at the time of the call. PlaybackVerified
// stays false because neither MCP transport runs a player.
type Presentation struct {
	Opens            string   `json:"opens" jsonschema:"what View opens: file, listing, page or gallery"`
	Entry            string   `json:"entry,omitempty" jsonschema:"relative path of the configured entry page"`
	DownloadKind     string   `json:"download_kind" jsonschema:"file or zip, including a stored ZIP archive"`
	PlaybackVerified bool     `json:"playback_verified" jsonschema:"false means the tool did not test playback"`
	ViewNote         string   `json:"view_note,omitempty" jsonschema:"what the recipient will see, including fallbacks and preview limitations"`
	Advisories       []string `json:"advisories,omitempty" jsonschema:"browser_required, quick_look_html_limited, entry_missing or view_downloads_zip"`
}

// Opens matches the public share route. A sole HTML file without an explicit
// entry is still a direct file, even though browsers render it as a page.
func Opens(entry string, listing, media bool, count int) string {
	switch {
	case media:
		return "gallery"
	case entry != "":
		return "page"
	case listing || count != 1:
		return "listing"
	default:
		return "file"
	}
}

// Describe takes the sole file's path when present. The count is the stored
// file count after packing, not the number of local paths the caller picked.
func Describe(entry string, listing, media bool, count int, solePath string) Presentation {
	p := Presentation{Opens: Opens(entry, listing, media, count), Entry: entry, DownloadKind: "file"}
	ext := strings.ToLower(path.Ext(solePath))
	if count != 1 || ext == ".zip" {
		p.DownloadKind = "zip"
	}
	switch {
	case p.Opens == "file" && ext == ".zip":
		p.ViewNote = "Either link downloads the ZIP. A file listing provides a landing page."
		p.Advisories = []string{"view_downloads_zip"}
	case p.Opens == "gallery":
		p.ViewNote = "View opens a browser gallery. Quick Look previews individual files."
		p.Advisories = []string{"browser_required"}
	case p.Opens == "page" || p.Opens == "file" && (ext == ".html" || ext == ".htm"):
		p.ViewNote = "View opens HTML in a browser such as Safari. In iPhone Quick Look, a script-generated player or clip list may be blank. A standalone MP4 is preferable for native video preview."
		p.Advisories = []string{"browser_required", "quick_look_html_limited"}
	}
	return p
}

// DescribeManifest resolves the configured entry against the complete snapshot
// before a caller filters or limits its output. A live folder can change later.
// The two transports store different file types. Read their paths in place.
func DescribeManifest[T any](entry string, listing, media bool, files []T, pathOf func(T) string) Presentation {
	var sole string
	if len(files) == 1 {
		sole = pathOf(files[0])
	}
	if entry == "" || media || slices.ContainsFunc(files, func(f T) bool { return pathOf(f) == entry }) {
		return Describe(entry, listing, media, len(files), sole)
	}
	// The public route skips the site redirect and applies the ordinary
	// single-file or listing rule. Preserve entry so the owner can fix it.
	p := Describe("", listing, media, len(files), sole)
	p.Entry = entry
	p.Advisories = append(p.Advisories, "entry_missing")
	note := "The configured entry is missing. View falls back to the file listing."
	if p.Opens == "file" {
		note = "The configured entry is missing. View falls back to the only file."
	}
	p.ViewNote = strings.TrimSpace(note + " " + p.ViewNote)
	return p
}
