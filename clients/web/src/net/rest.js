// Transport: PostgREST, and nothing else.
//
// This layer knows the wire and nothing about the UI, so a protocol change is a
// change in one file. It never sees a plaintext: callers seal before inserting and
// unseal after reading.

const COLUMNS = "id,server,room,iv,ct,created_at";

export class Rest {
  /**
   * @param {{url: string, anonKey: string}} config
   */
  constructor(config) {
    this.url = String(config.url).replace(/\/+$/, "");
    this.key = config.anonKey;
  }

  async #request(path, init = {}) {
    const res = await fetch(this.url + path, {
      ...init,
      headers: {
        apikey: this.key,
        Authorization: `Bearer ${this.key}`,
        Accept: "application/json",
        ...(init.headers || {}),
      },
    });

    if (!res.ok) {
      // Supabase puts the useful part in `message` for RLS and constraint errors;
      // losing it turns a five-second fix into an afternoon.
      let detail = "";
      try {
        detail = await res.text();
      } catch {
        /* ignore */
      }
      throw new Error(`backend ${res.status}: ${detail.slice(0, 300)}`);
    }

    return res;
  }

  /**
   * Rows in one room.
   * @param {string} room
   * @param {{order?: string, limit?: number, beforeId?: number}} [options]
   */
  async rows(room, { order = "id.desc", limit = 50, beforeId = null } = {}) {
    const query = new URLSearchParams({
      select: COLUMNS,
      room: `eq.${room}`,
      order,
      limit: String(limit),
    });
    if (beforeId != null) query.set("id", `lt.${beforeId}`);

    const res = await this.#request(`/rest/v1/messages?${query}`);
    return res.json();
  }

  /** Oldest first, for replaying a settings log from the beginning. */
  async oldest(room, limit = 500) {
    return this.rows(room, { order: "id.asc", limit });
  }

  /** Rows newer than a cursor, oldest first: "what did I miss". */
  async since(room, afterId, limit = 200) {
    const query = new URLSearchParams({
      select: COLUMNS,
      room: `eq.${room}`,
      id: `gt.${afterId}`,
      order: "id.asc",
      limit: String(limit),
    });
    const res = await this.#request(`/rest/v1/messages?${query}`);
    return res.json();
  }

  /**
   * Append one sealed row.
   *
   * Direct insert is allowed by `setup-servers.sql` only for servers that are not
   * registered in `hive_servers` — the legacy unprotected case. A protected server
   * needs `hive_post` with a write token; this throws with the backend's message
   * rather than pretending it worked.
   */
  async insert({ server, room, iv, ct }) {
    const res = await this.#request("/rest/v1/messages?select=" + COLUMNS, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        // Without this PostgREST answers 201 with an empty body.
        Prefer: "return=representation",
      },
      body: JSON.stringify({ server, room, iv, ct }),
    });

    const rows = await res.json();
    const row = rows[0];
    if (!row) throw new Error("insert returned no row");
    return row;
  }
}
