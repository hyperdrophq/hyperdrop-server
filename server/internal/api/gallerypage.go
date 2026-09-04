package api

// galleryTmpl is a media share's public page: a justified thumbnail grid, a
// lightbox, sorting, filtering, search and a slideshow.
//
// Self-contained like every other public page here: inline CSS, inline
// vanilla JS, inline SVG, no request to anything but this server. It renders
// on the APP origin (isPagePath) while every picture it points at is an
// absolute URL on the FILE origin, so a viewer's cookie reaches the bytes
// (openDests honours image, video and audio) and no uploaded file is ever
// same-origin with this page.
//
// Two mechanical constraints shape the source below. A Go raw string cannot
// hold a backtick, so the script uses no template literals; and html/template
// parses what is inside <script>, so the script carries no regex literals and
// the one action in a script is the item JSON, which json.Marshal has already
// escaped out of </script>.
//
// The grid is justified by FLEXBOX rather than by measurement: each tile
// carries a flex-grow proportional to its aspect ratio, and flex-wrap fills
// each line, so a 2,000-item gallery lays out as fast as a 20-item one and a
// resize costs no JavaScript except at the one breakpoint where the tile
// height itself changes. Tiles crop (object-fit: cover) rather than
// distorting, and the grid's ::after with an enormous flex-grow stops the
// last line stretching its two survivors across the whole width.
var galleryTmpl = page("gallery", "gallery.html")
