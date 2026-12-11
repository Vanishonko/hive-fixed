// Backend coordinates for this deployment.
//
// The anon key is public by design: row level security in the database is what
// protects the table, and a row is useless without a server's secret. Leave the
// values empty to see the "not configured" notice instead of a broken app.
window.HIVE_CONFIG = {
  supabaseUrl: "https://kkdoytehcvnjefuibvdj.supabase.co",
  supabaseAnonKey: "sb_publishable_zKwERBdWl9svJE8craZRmQ_NaR1JXI_",
};
