// Where this browser stopped in a video or audio file, for the player page
// and the gallery: kept in localStorage under "hd.positions" and sent to no
// server. The rules are core/playpos's, and pagePositions.spec.ts in the web
// client runs its fixture over this file. The storage can be missing, full or
// hold anything, so a read falls back to the beginning and a write that fails
// keeps nothing.
//
// A key is {id: "<share>/<slug>", size, committedMs}: a replaced file keeps
// its slug and changes one of the other two.
var hdPositions = (function(){
  var STORE = "hd.positions";
  var MAX_KEPT = 200, MAX_AGE_MS = 180 * 24 * 3600 * 1000;
  var SAVE_EVERY_MS = 5000, LINE_MS = 6000;

  function decide(s){
    if (s.durationMs < 60000) return "leave";
    var left = Math.min(Math.max(Math.floor(s.durationMs * 3 / 100), 10000), 180000);
    if (s.ended || s.atMs >= s.durationMs - left) return "forget";
    if (s.atMs >= 10000) return "save";
    return s.moved ? "forget" : "leave";
  }

  function startMs(savedMs){ return Math.max(0, savedMs - 3000); }

  function label(ms){
    var s = Math.floor(ms / 1000), m = Math.floor(s / 60), h = Math.floor(s / 3600);
    function two(n){ return (n < 10 ? "0" : "") + n; }
    return h > 0 ? h + ":" + two(m % 60) + ":" + two(s % 60) : m + ":" + two(s % 60);
  }

  function isPlace(p){
    return !!p && typeof p === "object" && isFinite(p.size) && isFinite(p.committedMs) &&
      typeof p.atMs === "number" && isFinite(p.atMs) && typeof p.savedMs === "number";
  }

  function read(){
    var out = {};
    try {
      var all = JSON.parse(localStorage.getItem(STORE)) || {}, oldest = Date.now() - MAX_AGE_MS;
      Object.keys(all).forEach(function(id){
        if (isPlace(all[id]) && all[id].savedMs >= oldest) out[id] = all[id];
      });
    } catch (e) {}
    return out;
  }

  function write(places){
    try {
      var ids = Object.keys(places);
      if (ids.length === 0) { localStorage.removeItem(STORE); return; }
      ids.sort(function(a, b){ return places[b].savedMs - places[a].savedMs; });
      var kept = {};
      ids.slice(0, MAX_KEPT).forEach(function(id){ kept[id] = places[id]; });
      localStorage.setItem(STORE, JSON.stringify(kept));
    } catch (e) {}
  }

  function start(key){
    var p = read()[key.id];
    return p && p.size === key.size && p.committedMs === key.committedMs ? startMs(p.atMs) : 0;
  }

  function forget(key){
    var places = read();
    if (!places[key.id]) return;
    delete places[key.id];
    write(places);
  }

  function save(key, stop){
    var what = decide(stop);
    if (what === "forget") forget(key);
    if (what !== "save") return;
    var places = read();
    places[key.id] = {size: key.size, committedMs: key.committedMs, atMs: Math.floor(stop.atMs), savedMs: Date.now()};
    write(places);
  }

  // follow resumes media where key was left, says so in host, and keeps its
  // place from then on. It is called before the player is told to play. stop
  // keeps the last place and lets the player go; it runs while the player
  // still has its file, or right after it lost it.
  function follow(media, key, host){
    var at = 0;           // where the resume went, in ms
    var jump = -1;        // the page's own seek under way, in seconds
    var placed = false;   // the resume has been decided
    var went = false;     // it has played, or the person moved it
    var last = {atMs: 0, durationMs: 0};
    var savedAt = 0, line = null, timer = 0;

    function now(){
      if (media.readyState > 0 && isFinite(media.duration)) {
        last = {atMs: media.currentTime * 1000, durationMs: media.duration * 1000};
      }
      return last;
    }
    function keep(how){
      var s = now();
      if (!went) return;
      savedAt = Date.now();
      save(key, {atMs: s.atMs, durationMs: s.durationMs, ended: how === "ended", moved: how === "moved"});
    }
    function go(seconds){ jump = seconds; media.currentTime = seconds; }
    function hush(){
      clearTimeout(timer);
      if (line && line.parentNode) line.parentNode.removeChild(line);
      line = null;
    }
    function say(){
      line = document.createElement("div");
      line.className = "resumed";
      line.appendChild(document.createTextNode("Resumed at " + label(at) + " · "));
      var over = document.createElement("button");
      over.type = "button";
      over.textContent = "Start Over";
      over.addEventListener("click", function(){
        hush();
        at = 0;
        go(0);
        forget(key);
        var p = media.play();
        if (p && p.catch) p.catch(function(){});
      });
      line.appendChild(over);
      host.appendChild(line);
      timer = setTimeout(hush, LINE_MS);
    }
    function place(){
      if (placed) return;
      placed = true;
      at = start(key);
      if (at <= 0 || at >= media.duration * 1000) { at = 0; return; }
      go(at / 1000);
      say();
    }

    var on = {
      loadedmetadata: place,
      // A browser may drop a seek made before it has any data.
      canplay: function(){ if (at > 0 && !went && media.currentTime < at / 1000 - 1) go(at / 1000); },
      playing: function(){ went = true; },
      timeupdate: function(){
        if (went && !media.seeking && Date.now() - savedAt >= SAVE_EVERY_MS) keep(); else now();
      },
      pause: function(){ keep(); },
      ended: function(){ went = true; keep("ended"); },
      seeked: function(){
        var own = jump >= 0 && Math.abs(media.currentTime - jump) < 1;
        jump = -1;
        if (own) return;
        went = true;
        keep("moved");
      }
    };
    function away(){ keep(); }
    function hidden(){ if (document.visibilityState === "hidden") keep(); }
    Object.keys(on).forEach(function(name){ media.addEventListener(name, on[name]); });
    window.addEventListener("pagehide", away);
    document.addEventListener("visibilitychange", hidden);
    if (media.readyState > 0) place();

    return {
      media: media,
      stop: function(){
        keep();
        hush();
        Object.keys(on).forEach(function(name){ media.removeEventListener(name, on[name]); });
        window.removeEventListener("pagehide", away);
        document.removeEventListener("visibilitychange", hidden);
      }
    };
  }

  return {decide: decide, startMs: startMs, label: label, start: start, save: save, forget: forget, follow: follow};
})();
