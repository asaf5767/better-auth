import type { DBTransactionAdapter, Where } from "@better-auth/core/db/adapter";
import type { SchemaClient, Scope } from "../types";

export const MAX_CLIENT_UPDATE_ATTEMPTS = 3;

export function updateOAuthClientRow(
	adapter: DBTransactionAdapter,
	model: string,
	where: Where[],
	client: Pick<SchemaClient, "metadataRevision">,
	changes: Record<string, unknown>,
) {
	const revision = client.metadataRevision ?? null;
	return adapter.incrementOne<SchemaClient<Scope[]>>({
		model,
		where: [...where, { field: "metadataRevision", value: revision }],
		increment: {},
		set: { ...changes, metadataRevision: (revision ?? 0) + 1 },
	});
}
