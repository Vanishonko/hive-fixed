// The live project is not committed. Copy this file to config.js and fill it in.
//
// The key is Supabase's *publishable* (anon) key: it is public by design, embedded in
// the web app for every visitor. It grants no access beyond what row-level security
// allows. Everything Hive stores is encrypted client-side, so this key is not a
// secret in the usual sense — but keeping the project reference out of the repository
// is still the polite default.
window.HIVE_CONFIG = {
  supabaseUrl: "https://<project-ref>.supabase.co",
  supabaseAnonKey: "<publishable-key>",
};
