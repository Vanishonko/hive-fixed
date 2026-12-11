// Boot: read config, build the store, mount the UI, and open a server if the URL
// already names one.
//
// No framework, no build step. The modules are plain ES modules served from this
// origin, which is what keeps the CSP strict (`script-src 'self'`) and the deploy
// story as simple as upstream's.

import { Store } from "./state/store.js";
import { mountApp } from "./ui/app.js";

const config = window.HIVE_CONFIG ?? { supabaseUrl: "", supabaseAnonKey: "" };

if (!config.supabaseUrl || !config.supabaseAnonKey) {
  document.body.textContent =
    "config.js is not filled in: set supabaseUrl and supabaseAnonKey, or use demo mode.";
  throw new Error("missing config");
}

const store = new Store({ url: config.supabaseUrl, anonKey: config.supabaseAnonKey });

mountApp(store);

// An invite link is `<page>#<secret>`. Reading it here never sends the fragment
// anywhere: it stays in this process and derives the keys locally.
const fragment = location.hash.slice(1).replace(/^i\./, "");
if (fragment) {
  void store.connect(fragment);
  // Do not leave the secret in the address bar, where it ends up in screenshots,
  // history and shoulder-surfing range.
  history.replaceState(null, "", location.pathname);
}

// Surface unexpected failures instead of failing silently.
window.addEventListener("unhandledrejection", (event) => {
  console.error("unhandled rejection:", event.reason);
});
