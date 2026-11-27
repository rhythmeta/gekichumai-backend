import { readdir, readFile } from "node:fs/promises";
import type { Database } from "../../src/db/database.js";

/**
 * Applies every migration in filename order. Migrations are split on `;`, which
 * is safe because the schema contains no semicolons inside string literals.
 */
export const applyMigrations = async (db: Database): Promise<string[]> => {
	const directory = new URL("../../migrations/", import.meta.url);
	const files = (await readdir(directory))
		.filter((name) => name.endsWith(".sql"))
		.sort();
	for (const file of files) {
		const sql = await readFile(new URL(file, directory), "utf8");
		for (const statement of sql
			.split(";")
			.map((value) => value.trim())
			.filter(Boolean))
			await db.run(statement);
	}
	return files;
};

/** Deletes every row from the given tables, child tables first. */
export const clearTables = async (
	db: Database,
	tables: readonly string[],
): Promise<void> => {
	await db.batch(tables.map((table) => db.statement(`DELETE FROM ${table}`)));
};
