// Where a person stopped in a video or audio file, for the player page and
// the gallery. In a browser signed in to HyperDrop on this server it is the
// account's place, read from and sent to /api/me/positions, and nothing is
// kept here; in any other it is this browser's, in localStorage under
// "hd.positions", and is sent to no server. The page's first request tells
// the two apart. The rules are core/playpos's, and pagePositions.spec.ts in
// the web client runs its fixture over this file. The storage can be missing,
// full or hold anything, so a read falls back to the beginning and a write
// that fails keeps nothing.
//
// A key is {id: "<share>/<slug>", size, committedMs}: a replaced file keeps
// its slug and changes one of the other two.
var hdPositions = (function(){
  var STORE = "hd.positions";
  var MAX_KEPT = 200, MAX_AGE_MS = 180 * 24 * 3600 * 1000;
  var SAVE_EVERY_MS = 5000, LINE_MS = 6000;
  // The account's: how often a playing file is sent, how long the start waits
  // for the first answer, how long that answer is waited for at all, and how
  // long the line about a place that came too late stays.
  var SEND_EVERY_MS = 30000, START_WAIT_MS = 300, ASK_MS = 10000, LATE_LINE_MS = 10000;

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

  function request(path, init){
    init.credentials = "same-origin";
    init.cache = "no-store";
    init.headers = {"X-HyperDrop-Client": api.client, "X-HyperDrop-Background": "1"};
    if (init.body) init.headers["Content-Type"] = "application/json";
    return fetch("/api/me/positions" + path, init);
  }

  // ask reads the account's place. done gets the account's name with its place
  // in ms (-1 for none), or "" when there is no account to ask for: the browser is
  // signed in to none, or the server did not answer.
  function ask(key, done){
    var over = false;
    function end(account, atMs){
      if (over) return;
      over = true;
      clearTimeout(limit);
      done(account, atMs);
    }
    var limit = setTimeout(function(){ end("", -1); }, ASK_MS);
    if (!api.client || typeof fetch !== "function") { end("", -1); return; }
    request("/" + key.id + "?size=" + key.size + "&committedMs=" + key.committedMs, {}).then(function(r){
      if (!r.ok) { end("", -1); return; }
      return r.json().then(function(p){ end(p && p.account || "", p && typeof p.atMs === "number" && isFinite(p.atMs) ? p.atMs : -1); });
    }).then(null, function(){ end("", -1); });
  }

  // sender sends one file's places for the account named account, one request
  // at a time: a newer place replaces the one waiting, and one sent as the
  // page goes away gives up the request under way, which could arrive after
  // it. A place the server did not take waits for the next stop with the time
  // it was made. lost is told once the account no longer takes them (its
  // session ended, or the browser is signed in to another one), with the last
  // place it did not take. send alone sends what waits.
  function sender(key, account, lost){
    var waiting = null, under = null, dead = false;
    function send(leaving){
      if (dead || !waiting || (under && !leaving)) return;
      if (under && under.abort) under.abort();
      var p = waiting, mine = typeof AbortController === "function" ? new AbortController() : {};
      waiting = null;
      under = mine;
      var id = key.id.split("/");
      // over ends this request; false when a later one took its place.
      function over(taken){
        if (under !== mine) return false;
        under = null;
        if (!taken && !waiting) waiting = p;
        return true;
      }
      request("", {method: "POST", keepalive: true, signal: mine.signal, body: JSON.stringify({account: account, places: [{
        share: id[0], slug: id[1], size: key.size, committedMs: key.committedMs,
        atMs: p.atMs, agoMs: Math.max(0, Date.now() - p.savedMs)}]})}).then(function(r){
        if (r.status === 401 || r.status === 403 || r.status === 409) {
          if (over(false)) { dead = true; lost(waiting.stop); }
          return;
        }
        if (!r.ok) { over(false); return; }
        return r.json().then(function(b){
          var first = b && b.places && b.places[0], taken = !first || first.result !== "busy";
          if (over(taken) && taken) send();
        });
      }).then(null, function(){ over(false); });
    }
    return {
      put: function(atMs, stop, leaving){
        waiting = {atMs: Math.floor(atMs), stop: stop, savedMs: Date.now()};
        send(leaving);
      },
      send: send
    };
  }

  // follow resumes media where key was left, says so in host, and keeps its
  // place from then on. It is called before the player is told to play. The
  // start waits START_WAIT_MS for the account's place at most; one that comes
  // later is offered in the line and nothing jumps by itself. Nothing is kept
  // before the first answer, nor while that line is up: the place it names
  // stands until the person has chosen. stop keeps the last place and lets the
  // player go; it runs while the player still has its file, or right after it
  // lost it.
  function follow(media, key, host){
    var at = 0;           // where the resume went, in ms
    var jump = -1;        // the page's own seek under way, in seconds
    var placed = false;   // the resume has been decided
    var went = false;     // it has played, or the person moved it
    var last = {atMs: 0, durationMs: 0};
    var savedAt = 0, line = null, timer = 0, waiting = 0;
    var source = "";      // "account" or "browser" once known
    var offered = false;  // a place that came late is on the line
    var place = 0;        // where the kept place starts, in ms
    var tell = null;      // the account's sender
    var told = -1;        // where the player stood when it was last told, in ms

    function now(){
      if (media.readyState > 0 && isFinite(media.duration)) {
        last = {atMs: media.currentTime * 1000, durationMs: media.duration * 1000};
      }
      return last;
    }
    function keep(how){
      var s = now();
      if (!went || !source || offered) return;
      savedAt = Date.now();
      var stop = {atMs: s.atMs, durationMs: s.durationMs, ended: how === "ended", moved: how === "moved"};
      if (source === "browser") { save(key, stop); return; }
      // Standing where it stood is no new stop: another device may have moved
      // on since.
      if (Math.floor(s.atMs) === told && how !== "moved") { tell.send(how === "away"); return; }
      var what = decide(stop);
      if (what === "leave") return;
      told = Math.floor(s.atMs);
      tell.put(what === "save" ? stop.atMs : 0, stop, how === "away");
    }
    function go(seconds){ jump = seconds; media.currentTime = seconds; }
    function hush(){
      clearTimeout(timer);
      if (line && line.parentNode) line.parentNode.removeChild(line);
      line = null;
      offered = false;
    }
    function say(words, action, ms, act){
      hush();
      line = document.createElement("div");
      line.className = "resumed";
      line.appendChild(document.createTextNode(words + " · "));
      var button = document.createElement("button");
      button.type = "button";
      button.textContent = action;
      button.addEventListener("click", function(){
        hush();
        act();
        var p = media.play();
        if (p && p.catch) p.catch(function(){});
      });
      line.appendChild(button);
      host.appendChild(line);
      timer = setTimeout(hush, ms);
    }
    function startOver(){
      at = 0;
      went = true;
      go(0);
      if (source === "account") { told = 0; tell.put(0, {atMs: 0, durationMs: now().durationMs, moved: true}); } else forget(key);
    }
    function fits(){ return place > 0 && place < media.duration * 1000; }
    function begin(){
      if (placed) return;
      placed = true;
      clearTimeout(waiting);
      if (!source || !fits()) return;
      at = place;
      go(at / 1000);
      say("Resumed at " + label(at), "Start Over", LINE_MS, startOver);
    }
    function ready(){
      if (placed || waiting) return;
      if (source) begin(); else waiting = setTimeout(begin, START_WAIT_MS);
    }
    var gone = false;
    ask(key, function(account, atMs){
      if (gone) return;
      source = account ? "account" : "browser";
      tell = sender(key, account, function(stop){ source = "browser"; save(key, stop); });
      place = account ? startMs(Math.max(0, atMs)) : start(key);
      if (!placed) {
        if (media.readyState > 0) begin();
        return;
      }
      if (!fits()) return;
      say("Stopped at " + label(place) + (account ? " on another device" : ""), "Go There", LATE_LINE_MS, function(){
        went = true;
        go(place / 1000);
      });
      offered = true;
    });

    var on = {
      loadedmetadata: ready,
      // A browser may drop a seek made before it has any data.
      canplay: function(){ if (at > 0 && !went && media.currentTime < at / 1000 - 1) go(at / 1000); },
      playing: function(){ if (placed) went = true; },
      timeupdate: function(){
        if (placed && !media.paused) went = true;
        var every = source === "account" ? SEND_EVERY_MS : SAVE_EVERY_MS;
        if (went && !media.seeking && Date.now() - savedAt >= every) keep(); else now();
      },
      pause: function(){ keep(); },
      ended: function(){ went = true; keep("ended"); },
      seeked: function(){
        var own = jump >= 0 && Math.abs(media.currentTime - jump) < 1;
        jump = -1;
        if (own) return;
        // Moved before the start was decided: this is where it starts.
        placed = true;
        clearTimeout(waiting);
        went = true;
        keep("moved");
      }
    };
    function away(){ keep("away"); }
    function hidden(){ if (document.visibilityState === "hidden") keep("away"); }
    Object.keys(on).forEach(function(name){ media.addEventListener(name, on[name]); });
    window.addEventListener("pagehide", away);
    document.addEventListener("visibilitychange", hidden);
    if (media.readyState > 0) ready();

    return {
      media: media,
      stop: function(){
        keep("away");
        gone = true;
        clearTimeout(waiting);
        hush();
        Object.keys(on).forEach(function(name){ media.removeEventListener(name, on[name]); });
        window.removeEventListener("pagehide", away);
        document.removeEventListener("visibilitychange", hidden);
      }
    };
  }

  // client is the page's X-HyperDrop-Client, which the page sets; without it
  // the places are this browser's.
  var api = {client: "", decide: decide, startMs: startMs, label: label, start: start, save: save, forget: forget, follow: follow};
  return api;
})();
