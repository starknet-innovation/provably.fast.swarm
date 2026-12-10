import { DatabaseSync } from "node:sqlite";

class LocalD1Statement {
  constructor(database, sql, values = []) {
    this.database = database;
    this.sql = sql;
    this.values = values;
  }

  bind(...values) {
    return new LocalD1Statement(this.database, this.sql, values);
  }

  async all() {
    const statement = this.database.sqlite.prepare(this.sql);
    const results = statement.all(...this.values);
    const meta = this.database.sqlite.prepare(
      "SELECT changes() AS changes, last_insert_rowid() AS last_row_id",
    ).get();
    return { success: true, results, meta };
  }

  async first(column) {
    const row = this.database.sqlite.prepare(this.sql).get(...this.values) ?? null;
    return column === undefined || row === null ? row : row[column] ?? null;
  }

  async run() {
    const result = this.database.sqlite.prepare(this.sql).run(...this.values);
    return {
      success: true,
      results: [],
      meta: { changes: result.changes, last_row_id: result.lastInsertRowid },
    };
  }

  async raw() {
    const statement = this.database.sqlite.prepare(this.sql);
    const names = statement.columns().map((column) => column.name);
    return (await this.all()).results.map((row) => names.map((name) => row[name]));
  }
}

export class LocalD1Database {
  constructor() {
    this.sqlite = new DatabaseSync(":memory:");
  }

  prepare(sql) {
    return new LocalD1Statement(this, sql);
  }

  async batch(statements) {
    this.sqlite.exec("BEGIN IMMEDIATE");
    try {
      const results = [];
      for (const statement of statements) results.push(await statement.all());
      this.sqlite.exec("COMMIT");
      return results;
    } catch (error) {
      this.sqlite.exec("ROLLBACK");
      throw error;
    }
  }

  async exec(sql) {
    this.sqlite.exec(sql);
    return { count: 0, duration: 0 };
  }

  close() {
    this.sqlite.close();
  }
}
