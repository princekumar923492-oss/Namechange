/* XNF CRAFTS - small UI enhancements (no dependencies) */
(function () {
  "use strict";

  // Dismiss flash messages
  document.addEventListener("click", function (event) {
    var btn = event.target.closest("[data-dismiss]");
    if (btn) btn.closest(".flash").remove();
  });

  // Auto-hide flash messages
  document.querySelectorAll(".flash").forEach(function (flash) {
    setTimeout(function () {
      flash.style.transition = "opacity .3s ease, transform .3s ease";
      flash.style.opacity = "0";
      flash.style.transform = "translateY(-6px)";
      setTimeout(function () { flash.remove(); }, 320);
    }, 6000);
  });

  // Confirm dangerous actions
  document.addEventListener("submit", function (event) {
    var form = event.target.closest("form[data-confirm]");
    if (form && !window.confirm(form.dataset.confirm)) event.preventDefault();
  });

  // Show / hide password fields
  document.querySelectorAll("[data-toggle-password]").forEach(function (btn) {
    btn.addEventListener("click", function () {
      var input = document.getElementById(btn.dataset.togglePassword);
      if (!input) return;
      var show = input.type === "password";
      input.type = show ? "text" : "password";
      btn.textContent = show ? "Hide" : "Show";
    });
  });

  // Copy-to-clipboard buttons
  document.querySelectorAll("[data-copy]").forEach(function (btn) {
    btn.addEventListener("click", function () {
      var value = btn.dataset.copy;
      var done = function () {
        var old = btn.innerHTML;
        btn.innerHTML = "&#10003;";
        setTimeout(function () { btn.innerHTML = old; }, 1200);
      };
      if (navigator.clipboard && window.isSecureContext) {
        navigator.clipboard.writeText(value).then(done);
      } else {
        var area = document.createElement("textarea");
        area.value = value;
        area.style.position = "fixed";
        area.style.opacity = "0";
        document.body.appendChild(area);
        area.select();
        try { document.execCommand("copy"); done(); } catch (e) { /* ignore */ }
        area.remove();
      }
    });
  });

  // Close row menus when clicking elsewhere
  document.addEventListener("click", function (event) {
    document.querySelectorAll("details.row-menu[open]").forEach(function (menu) {
      if (!menu.contains(event.target)) menu.removeAttribute("open");
    });
  });

  // Let table/panel containers show row menus without clipping them
  function syncMenus() {
    document.querySelectorAll(".panel, .card").forEach(function (panel) {
      var anyOpen = panel.querySelector("details.row-menu[open]");
      panel.classList.toggle("menu-open", !!anyOpen);
      var wrap = panel.querySelector(".table-wrap, .tblwrap");
      if (wrap) wrap.classList.toggle("menu-open", !!anyOpen);
    });
  }
  document.addEventListener("toggle", syncMenus, true);

  // Scroll-reveal for below-the-fold sections
  var reduceMotion = window.matchMedia &&
    window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  if ("IntersectionObserver" in window && !reduceMotion) {
    var revealTargets = document.querySelectorAll(
      ".feature-card, .step-card, .faq-item, .section-head, .cta-band, .footer-inner");
    var io = new IntersectionObserver(function (entries) {
      entries.forEach(function (entry) {
        if (entry.isIntersecting) {
          entry.target.classList.add("in-view");
          io.unobserve(entry.target);
        }
      });
    }, { threshold: 0.12, rootMargin: "0px 0px -40px 0px" });
    revealTargets.forEach(function (el, i) {
      el.classList.add("pre-reveal");
      el.style.transitionDelay = Math.min(i % 6, 5) * 45 + "ms";
      io.observe(el);
    });
  }
})();

/* ═══════════════════════════════════════════════════════════════
   Dashboard · live bot stats + log console
   ═══════════════════════════════════════════════════════════════ */
(function () {
  "use strict";

  var statsBox = document.getElementById("bot-stats");
  if (!statsBox) return;

  var statusUrl = statsBox.dataset.statusUrl;
  var consoleBox = document.getElementById("bot-console");
  var logsUrl = consoleBox ? consoleBox.dataset.logsUrl : null;
  var lastLogId = 0;
  var lastRunning = false;
  var pollTimer = null;
  var stopped = false;
  var tickCount = 0;

  // When the session ends (logout in another tab / expiry), API calls are
  // answered with a redirect to /login. Stop polling right away and reload so
  // this tab follows the redirect instead of hammering the server forever.
  function sessionLost(res) {
    if (res.redirected || res.status === 401 || res.status === 403) return true;
    if (res.ok) {
      var type = (res.headers.get("content-type") || "").toLowerCase();
      if (type.indexOf("application/json") === -1) return true;
    }
    return false;
  }

  function stopForAuth() {
    if (stopped) return;
    stopped = true;
    if (pollTimer) clearTimeout(pollTimer);
    window.location.reload();
  }

  function readJson(res) {
    if (stopped) return null;
    if (sessionLost(res)) {
      stopForAuth();
      return null;
    }
    return res.ok ? res.json() : null;
  }

  function setText(id, value) {
    var el = document.getElementById(id);
    if (el && el.textContent !== String(value)) el.textContent = value;
  }

  function applyStats(payload) {
    var stats = payload.stats || {};
    setText("stat-total", stats.total || 0);
    setText("stat-online", stats.online || 0);
    setText("stat-banned", stats.banned || 0);
    setText("stat-offline", stats.offline || 0);
    setText("stat-idle", stats.idle || 0);
    setText("side-total", stats.total || 0);
    setText("side-online", stats.online || 0);
    setText("side-idle", stats.idle || 0);
    setText("side-offline", stats.offline || 0);
    setText("side-banned", stats.banned || 0);
    setText("like-count", payload.likes || 0);
    var mapsBox = document.getElementById("active-maps");
    if (mapsBox) {
      var maps = payload.active_maps || [];
      if (!maps.length) {
        mapsBox.textContent = "Abhi koi match nahi chal raha.";
      } else {
        mapsBox.textContent = "🔴 LIVE maps: " + maps.map(function (m) {
          var n = m.users || 0;
          return (m.map_code || "?") + " · " + n + " user" + (n === 1 ? "" : "s");
        }).join("  |  ");
      }
    }

    var pill = document.getElementById("run-pill");
    var running = !!payload.running;
    var stopping = running && !!payload.stopping;
    var jobStatus = payload.job && payload.job.status;
    var queued = jobStatus === "queued" || jobStatus === "starting";
    lastRunning = running;
    if (pill) {
      pill.textContent = stopping ? "Stopping\u2026"
        : (queued ? "Queued\u2026" : (running ? "Running" : "Idle"));
      pill.classList.toggle("pill-running", running && !stopping);
      pill.classList.toggle("pill-stopping", stopping);
      pill.classList.toggle("pill-cancelled", !running);
    }
    var startBtn = document.getElementById("start-btn");
    if (startBtn) {
      startBtn.disabled = running || stopping ||
        startBtn.getAttribute("data-blocked") === "1";
    }
    var stopBtn = document.getElementById("stop-btn");
    if (stopBtn) stopBtn.disabled = !running;
    document.querySelectorAll("[data-lock-while-running]").forEach(function (el) {
      el.disabled = running;
    });
    var run = payload.run;
    if (run) {
      var RUN_LABELS = { queued: "Queued", starting: "Starting", running: "Running", stopping: "Stopping", completed: "Completed", failed: "Failed", stopped: "Stopped", cancelled: "Cancelled" };
      setText("run-status-text", RUN_LABELS[run.status] || run.status);
      setText("run-joined-text", run.joined + "/" + run.total_bots);
    }

    // live per-ID status chips (Online / Playing / Offline / Banned)
    var BOT_LABELS = { idle: "Online", online: "Playing", offline: "Offline", banned: "Banned" };
    var statuses = payload.account_statuses || {};
    document.querySelectorAll("[data-acct-id]").forEach(function (row) {
      var st = statuses[row.getAttribute("data-acct-id")];
      if (!st) return;
      var chip = row.querySelector(".acct-status");
      if (!chip) return;
      var label = BOT_LABELS[st] || st.charAt(0).toUpperCase() + st.slice(1);
      if (chip.textContent !== label) chip.textContent = label;
      var cls = "chip acct-status pill-bot-" + st;
      if (chip.className !== cls) chip.className = cls;
    });
  }

  function pollStatus() {
    if (stopped) return Promise.resolve();
    return fetch(statusUrl, { headers: { "Accept": "application/json" },
                              cache: "no-store" })
      .then(readJson)
      .then(function (data) { if (data && !stopped) applyStats(data); })
      .catch(function () { /* keep last values */ });
  }

  function fmtTime(ts) {
    if (!ts) return "";
    var parts = String(ts).split(" ");
    return parts.length > 1 ? parts[1] : ts;
  }

  function addLog(line, animate) {
    if (!consoleBox) return;
    var empty = consoleBox.querySelector(".log-empty");
    if (empty) empty.remove();
    var row = document.createElement("div");
    row.className = "log-line log-" + (line.level || "info");
    if (!animate) row.style.animation = "none";
    var time = document.createElement("span");
    time.className = "log-time";
    time.textContent = fmtTime(line.created_at);
    var msg = document.createElement("span");
    msg.className = "log-msg";
    msg.textContent = line.message;
    row.appendChild(time);
    row.appendChild(msg);
    consoleBox.appendChild(row);
  }

  function nearBottom() {
    return consoleBox.scrollHeight - consoleBox.scrollTop -
      consoleBox.clientHeight < 70;
  }

  function pollLogs() {
    if (stopped || !logsUrl) return;
    fetch(logsUrl + "?after=" + lastLogId,
          { headers: { "Accept": "application/json" } })
      .then(readJson)
      .then(function (data) {
        if (stopped || !data || !data.logs || !data.logs.length) return;
        var stick = nearBottom();
        data.logs.forEach(function (line) {
          addLog(line, true);
          lastLogId = Math.max(lastLogId, line.id);
        });
        while (consoleBox.children.length > 500) {
          consoleBox.removeChild(consoleBox.firstChild);
        }
        if (stick) consoleBox.scrollTop = consoleBox.scrollHeight;
      })
      .catch(function () { /* ignore */ });
  }

  if (consoleBox && !consoleBox.children.length) {
    var empty = document.createElement("div");
    empty.className = "log-empty";
    empty.textContent = "No logs yet. Start a session to see live activity.";
    consoleBox.appendChild(empty);
  }

  function schedule(delay) {
    if (stopped) return;
    pollTimer = setTimeout(tick, delay);
  }

  function tick() {
    if (stopped) return;
    if (document.hidden) { schedule(15000); return; }
    pollStatus().then(function () {
      tickCount += 1;
      // While a session runs, logs are polled every tick. When idle, only
      // every 4th tick - the dashboard stays light on slow phones.
      if (lastRunning || tickCount % 4 === 1) pollLogs();
      schedule(lastRunning ? 3000 : 8000);
    });
  }

  pollLogs();
  tick();
  document.addEventListener("visibilitychange", function () {
    if (!document.hidden && !stopped) {
      if (pollTimer) clearTimeout(pollTimer);
      tick();
    }
  });
})();

/* File drop labels (dashboard + admin upload forms) */
(function () {
  "use strict";
  document.querySelectorAll(".file-drop").forEach(function (drop) {
    var input = drop.querySelector("input[type='file']");
    if (!input) return;
    var label = drop.querySelector(".file-drop-text");
    var defaultText = label ? label.textContent : "";

    function showFile() {
      if (input.files && input.files.length) {
        drop.classList.add("has-file");
        if (label) label.textContent = input.files[0].name;
      } else {
        drop.classList.remove("has-file");
        if (label) label.textContent = defaultText;
      }
    }

    input.addEventListener("change", showFile);
    ["dragenter", "dragover"].forEach(function (evt) {
      drop.addEventListener(evt, function (e) {
        e.preventDefault();
        drop.classList.add("dragging");
      });
    });
    drop.addEventListener("dragleave", function () {
      drop.classList.remove("dragging");
    });
    drop.addEventListener("drop", function (e) {
      e.preventDefault();
      drop.classList.remove("dragging");
      if (e.dataTransfer && e.dataTransfer.files && e.dataTransfer.files.length) {
        try {
          input.files = e.dataTransfer.files;
          showFile();
        } catch (err) { /* older browsers just ignore */ }
      }
    });
  });
})();

