// Rendering. The only file that touches the DOM.
//
// Messages are keyed by row id: adding one appends one element, and an update
// rewrites one element's text. There is no "clear the list and rebuild it", which
// is the single biggest reason upstream's UI felt slow — `renderLog` rebuilt every
// loaded row on every change.

const $ = (id) => document.getElementById(id);

export function mountApp(store) {
  const els = {
    connect: $("connect"),
    connectForm: $("connectForm"),
    secret: $("secret"),
    connectError: $("connectError"),
    app: $("app"),
    serverName: $("serverName"),
    serverId: $("serverId"),
    channels: $("channels"),
    myUid: $("myUid"),
    channelName: $("channelName"),
    status: $("status"),
    log: $("log"),
    composer: $("composer"),
    text: $("text"),
  };

  /** @type {Map<number, HTMLElement>} row id -> element */
  const rows = new Map();
  let channelLayout = "";
  let rowLayout = "";

  els.connectForm.addEventListener("submit", (event) => {
    event.preventDefault();
    const raw = els.secret.value.trim();
    if (!raw) return;
    // Accept a full invite link or a bare secret, with or without the hash/id prefix.
    const fragment = raw.replace(/^.*#/, "").replace(/^i\./, "");
    void store.connect(fragment);
  });

  els.composer.addEventListener("submit", async (event) => {
    event.preventDefault();
    const text = els.text.value;
    els.text.value = "";
    await store.send(text);
    els.text.focus();
  });

  store.subscribe(render);

  function render(state) {
    // Connection screen until a server is open; after that the app is live even
    // while it is refreshing, so the UI never flashes back to the login box.
    const open = state.server !== null;
    els.connect.hidden = open;
    els.app.hidden = !open;

    if (state.status === "error" && state.error) {
      els.connectError.hidden = false;
      els.connectError.textContent = state.error;
    } else {
      els.connectError.hidden = true;
    }

    if (!open) return;

    els.serverName.textContent = state.serverName ?? "(unnamed server)";
    els.serverId.textContent = short(state.server.id, 16);
    els.serverId.title = state.server.id;
    els.myUid.textContent = state.identity?.uid ?? "";

    els.channelName.textContent = state.current ? `# ${state.current.name}` : "";
    els.status.textContent = statusLine(state);

    renderChannels(state);
    renderMessages(state);
  }

  function statusLine(state) {
    if (state.status === "connecting") return "opening…";
    if (state.error) return state.error;
    if (state.busy) return "sending…";
    const untrusted = state.messages.filter((m) => !m.trusted).length;
    const base = `${state.messages.length} message(s)`;
    return untrusted ? `${base} — ${untrusted} did not verify` : base;
  }

  function renderChannels(state) {
    // The channel list is small and changes rarely, so rebuilding it is honest
    // rather than clever.
    const signature = state.channels.map((c) => c.id).join(",") + "|" + (state.current?.id ?? "");
    if (signature === channelLayout) return;
    channelLayout = signature;

    els.channels.replaceChildren();
    for (const channel of state.channels) {
      const li = document.createElement("li");
      li.textContent = `# ${channel.name}`;
      li.dataset.id = channel.id;
      if (state.current?.id === channel.id) li.setAttribute("aria-current", "true");
      li.addEventListener("click", () => {
        if (state.current?.id !== channel.id) void store.select(channel.id);
      });
      els.channels.append(li);
    }
  }

  function renderMessages(state) {
    const wanted = state.messages;
    const signature = wanted.map((m) => m.id).join(",");

    // Structure only changes when the set of rows changes.
    if (signature !== rowLayout) {
      rowLayout = signature;
      const wantedIds = new Set(wanted.map((m) => m.id));

      for (const [id, el] of rows) {
        if (!wantedIds.has(id)) {
          el.remove();
          rows.delete(id);
        }
      }

      for (const message of wanted) {
        let el = rows.get(message.id);
        if (!el) {
          el = createRow();
          rows.set(message.id, el);
        }
        // Appending in ascending order leaves the list ordered without a sort.
        els.log.append(el);
      }
    }

    // Content is cheap to rewrite, and only changes when a row changed.
    for (const message of wanted) {
      updateRow(rows.get(message.id), message);
    }

    stickToBottom(wanted.length);
  }

  function createRow() {
    const el = document.createElement("div");
    el.className = "msg";

    const time = document.createElement("span");
    time.className = "time";

    const who = document.createElement("span");
    who.className = "who";

    const text = document.createElement("span");
    text.className = "text";

    el.append(time, who, text);
    return el;
  }

  function updateRow(el, message) {
    if (!el) return;

    const time = el.querySelector(".time");
    const who = el.querySelector(".who");
    const text = el.querySelector(".text");

    time.textContent = formatTime(message.at);
    time.title = `row #${message.id}`;
    who.textContent = message.uid.slice(0, 8);
    text.textContent = message.text;

    el.dataset.trusted = String(message.trusted);

    let warn = el.querySelector(".warn");
    if (!message.trusted) {
      if (!warn) {
        warn = document.createElement("span");
        warn.className = "warn";
        el.append(warn);
      }
      warn.textContent = `⚠ ${message.why}`;
    } else if (warn) {
      warn.remove();
    }
  }

  let lastCount = 0;
  function stickToBottom(count) {
    const log = els.log;
    const nearBottom = log.scrollHeight - log.scrollTop - log.clientHeight < 80;
    if (count > lastCount && nearBottom) log.scrollTop = log.scrollHeight;
    if (count !== lastCount) lastCount = count;
  }
}

function formatTime(iso) {
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return "";
  return date.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit" });
}

function short(value, n) {
  return value.length <= n ? value : value.slice(0, n) + "…";
}
