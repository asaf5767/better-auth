import type { GenericEndpointContext } from "@better-auth/core";
import { APIError, getSessionFromCtx } from "better-auth/api";
import { generateRandomString } from "better-auth/crypto";
import type { ClientJwks } from "../client-jwks";
import { assertValidClientJwks } from "../client-jwks";
import {
	getClientIdTokenSigningAlg,
	getClientMetadataDocumentValidatedAt,
	stripReservedOAuthClientMetadataExtensions,
	toStoredClientMetadata,
} from "../client-metadata";
import { getEndpointUrl } from "../dpop";
import type { OAuthClientRegistrationMetadata } from "../register";
import {
	assertClientRegistrationJwksUri,
	assertEndSessionClientOrigins,
	assertPostLogoutRedirectOrigins,
	checkOAuthClient,
	oauthToSchema,
	schemaToOAuth,
} from "../register";
import type {
	OAuthClientAdministrativeResponse,
	OAuthClientRegistrationResponse,
	OAuthOptions,
	SchemaClient,
	Scope,
} from "../types";
import type { GrantType } from "../types/oauth";
import {
	assertNotTrustedClient,
	deriveSectorIdentifier,
	getClient,
	isPublicClient,
	parseClientMetadata,
	storeClientSecret,
} from "../utils";
import { verifyClientAssertion } from "../utils/client-assertion";
import {
	normalizeClientCredentialsScopes,
	validateClientCredentialsScopes,
} from "./client-credentials";
import { assertClientPrivileges } from "./privileges";
import { MAX_CLIENT_UPDATE_ATTEMPTS, updateOAuthClientRow } from "./revision";

type OAuthClientUpdate = Omit<
	OAuthClientRegistrationMetadata,
	| "application_type"
	| "client_id"
	| "resources"
	| "backchannel_logout_uri"
	| "frontchannel_logout_uri"
	| "id_token_signed_response_alg"
> & {
	application_type?: "web" | "native";
	id_token_signed_response_alg?: string | null;
	client_credentials_scopes?: string[];
	/** `null` removes the URI and `backchannel_logout_session_required`. */
	backchannel_logout_uri?: string | null;
	/** `null` removes the URI and `frontchannel_logout_session_required`. */
	frontchannel_logout_uri?: string | null;
};

export async function getClientEndpoint(
	ctx: GenericEndpointContext & { query: { client_id: string } },
	opts: OAuthOptions<Scope[]>,
) {
	const session = await getSessionFromCtx(ctx);
	await assertClientPrivileges(ctx, session, opts, "read", ctx.query.client_id);
	if (!session) throw new APIError("UNAUTHORIZED");

	const client = await getClient(ctx, opts, ctx.query.client_id);
	if (!client) {
		throw new APIError("NOT_FOUND", {
			error_description: "client not found",
			error: "not_found",
		});
	}

	if (client.userId) {
		if (client.userId !== session.user.id) throw new APIError("UNAUTHORIZED");
	} else if (client.referenceId && opts.clientReference) {
		if (client.referenceId !== (await opts.clientReference(session)))
			throw new APIError("UNAUTHORIZED");
	} else {
		throw new APIError("UNAUTHORIZED");
	}

	// Never return @internal client_secret
	const res = schemaToOAuth(client);
	res.client_secret = undefined;
	return res;
}

/**
 * Provides public client fields for any logged-in user.
 * This is commonly used to display information on login flow pages.
 */
export async function getClientPublicEndpoint(
	ctx: GenericEndpointContext,
	opts: OAuthOptions<Scope[]>,
	clientId: string,
) {
	const client = await getClient(ctx, opts, clientId);
	if (!client) {
		throw new APIError("NOT_FOUND", {
			error_description: "client not found",
			error: "not_found",
		});
	}
	if (client.disabled) {
		throw new APIError("NOT_FOUND", {
			error_description: "client not found",
			error: "not_found",
		});
	}
	// Manually provide common client fields for login flow pages
	const res = schemaToOAuth({
		clientId: client.clientId,
		name: client.name,
		uri: client.uri,
		contacts: client.contacts,
		icon: client.icon,
		tos: client.tos,
		policy: client.policy,
	});
	return res;
}

export async function getClientsEndpoint(
	ctx: GenericEndpointContext,
	opts: OAuthOptions<Scope[]>,
) {
	const session = await getSessionFromCtx(ctx);
	await assertClientPrivileges(ctx, session, opts, "list");
	if (!session) throw new APIError("UNAUTHORIZED");

	const referenceId = await opts.clientReference?.(session);
	if (referenceId) {
		const dbClients = await ctx.context.adapter
			.findMany<SchemaClient<Scope[]>>({
				model: "oauthClient",
				where: [{ field: "referenceId", value: referenceId }],
			})
			.then((res) => {
				if (!res) return null;
				return res.map((v) => {
					const res = schemaToOAuth(v);
					res.client_secret = undefined;
					return res;
				});
			});
		return dbClients;
	} else if (session.user.id) {
		const dbClients = await ctx.context.adapter
			.findMany<SchemaClient<Scope[]>>({
				model: "oauthClient",
				where: [{ field: "userId", value: session.user.id }],
			})
			.then((res) => {
				if (!res) return null;
				return res.map((v) => {
					const res = schemaToOAuth(v);
					res.client_secret = undefined;
					return res;
				});
			});
		return dbClients;
	} else {
		throw new APIError("BAD_REQUEST", {
			message: "either user_id or reference_id must be provided",
		});
	}
}

export async function deleteClientEndpoint(
	ctx: GenericEndpointContext & { body: { client_id: string } },
	opts: OAuthOptions<Scope[]>,
) {
	const session = await getSessionFromCtx(ctx);
	await assertClientPrivileges(
		ctx,
		session,
		opts,
		"delete",
		ctx.body.client_id,
	);
	if (!session) throw new APIError("UNAUTHORIZED");

	const clientId = ctx.body.client_id;
	assertNotTrustedClient(opts, clientId);

	const client = await getClient(ctx, opts, clientId);
	if (!client) {
		throw new APIError("NOT_FOUND", {
			error_description: "client not found",
			error: "not_found",
		});
	}

	if (client.userId) {
		if (client.userId !== session.user.id) throw new APIError("UNAUTHORIZED");
	} else if (client.referenceId && opts.clientReference) {
		if (client.referenceId !== (await opts.clientReference(session)))
			throw new APIError("UNAUTHORIZED");
	} else {
		throw new APIError("UNAUTHORIZED");
	}

	await ctx.context.adapter.delete({
		model: "oauthClient",
		where: [
			{
				field: "clientId",
				value: clientId,
			},
		],
	});
}

type OAuthClientUpdateContext = GenericEndpointContext & {
	body: {
		client_id: string;
		update: OAuthClientUpdate;
	};
};

export function updateClientEndpoint(
	ctx: OAuthClientUpdateContext,
	opts: OAuthOptions<Scope[]>,
	settings: { admin: true },
): Promise<OAuthClientAdministrativeResponse>;
export function updateClientEndpoint(
	ctx: OAuthClientUpdateContext,
	opts: OAuthOptions<Scope[]>,
	settings?: { admin?: false },
): Promise<OAuthClientRegistrationResponse>;
export async function updateClientEndpoint(
	ctx: OAuthClientUpdateContext,
	opts: OAuthOptions<Scope[]>,
	settings?: { admin?: boolean },
): Promise<
	OAuthClientAdministrativeResponse | OAuthClientRegistrationResponse
> {
	const session = await getSessionFromCtx(ctx);
	await assertClientPrivileges(
		ctx,
		session,
		opts,
		"update",
		ctx.body.client_id,
	);
	if (!session) throw new APIError("UNAUTHORIZED");

	const clientId = ctx.body.client_id;
	assertNotTrustedClient(opts, clientId);

	for (let attempt = 0; attempt < MAX_CLIENT_UPDATE_ATTEMPTS; attempt++) {
		const updated = await tryUpdateClient(ctx, opts, session, settings);
		if (updated) return updated;
	}
	throw new APIError("CONFLICT", {
		error_description: "client changed during the update",
		error: "invalid_client_metadata",
	});
}

async function tryUpdateClient(
	ctx: OAuthClientUpdateContext,
	opts: OAuthOptions<Scope[]>,
	session: NonNullable<Awaited<ReturnType<typeof getSessionFromCtx>>>,
	settings: { admin?: boolean } | undefined,
) {
	const clientId = ctx.body.client_id;
	const client = await getClient(ctx, opts, clientId);
	if (!client) {
		throw new APIError("NOT_FOUND", {
			error_description: "client not found",
			error: "not_found",
		});
	}

	const {
		client_credentials_scopes: rawClientCredentialsScopes,
		id_token_signed_response_alg: requestedAlgorithm,
		backchannel_logout_uri: backchannelLogoutUri,
		frontchannel_logout_uri: frontchannelLogoutUri,
		...otherUpdates
	} = ctx.body.update;
	const clearsBackchannelLogout = backchannelLogoutUri === null;
	const clearsFrontchannelLogout = frontchannelLogoutUri === null;
	const updates = {
		...otherUpdates,
		...(backchannelLogoutUri != null
			? { backchannel_logout_uri: backchannelLogoutUri }
			: {}),
		...(frontchannelLogoutUri != null
			? { frontchannel_logout_uri: frontchannelLogoutUri }
			: {}),
	};
	const hasUpdates =
		Object.keys(updates).length > 0 ||
		requestedAlgorithm !== undefined ||
		clearsBackchannelLogout ||
		clearsFrontchannelLogout;
	const ownsClient = client.userId
		? client.userId === session.user.id
		: client.referenceId && opts.clientReference
			? client.referenceId === (await opts.clientReference(session))
			: false;
	// An admin may change these server-owned settings on any client, including
	// metadata document and anonymous clients, which have no owner.
	const { enable_end_session: enableEndSession, ...clientUpdates } = updates;
	const isCrossOwnerServerConfiguration =
		!ownsClient &&
		settings?.admin &&
		(rawClientCredentialsScopes !== undefined ||
			enableEndSession !== undefined) &&
		requestedAlgorithm === undefined &&
		Object.keys(clientUpdates).length === 0 &&
		!clearsBackchannelLogout &&
		!clearsFrontchannelLogout;
	if (!ownsClient && !isCrossOwnerServerConfiguration) {
		throw new APIError(
			"UNAUTHORIZED",
			settings?.admin
				? {
						error_description:
							"only the client's owner can update it; on other clients, send only enable_end_session or client_credentials_scopes",
					}
				: undefined,
		);
	}
	if (
		isCrossOwnerServerConfiguration &&
		rawClientCredentialsScopes !== undefined
	) {
		await assertClientPrivileges(
			ctx,
			session,
			opts,
			"configure-client-credentials-scopes",
			clientId,
		);
	}

	if (!hasUpdates && rawClientCredentialsScopes === undefined) {
		// Never return @internal client_secret
		const res = schemaToOAuth(client);
		res.client_secret = undefined;
		if (settings?.admin) {
			return {
				...res,
				client_credentials_scopes: [...(client.clientCredentialsScopes ?? [])],
			};
		}
		return res;
	}

	const finalGrantTypes = (updates.grant_types ??
		client.grantTypes ??
		[]) as GrantType[];
	const finalTokenEndpointAuthMethod =
		updates.token_endpoint_auth_method ?? client.tokenEndpointAuthMethod;
	const clientCredentialsScopes =
		rawClientCredentialsScopes === undefined
			? undefined
			: normalizeClientCredentialsScopes(rawClientCredentialsScopes);
	if (clientCredentialsScopes !== undefined) {
		validateClientCredentialsScopes(
			clientCredentialsScopes,
			finalGrantTypes,
			finalTokenEndpointAuthMethod,
			opts,
		);
		if (
			clientCredentialsScopes.length > 0 &&
			!isCrossOwnerServerConfiguration
		) {
			await assertClientPrivileges(
				ctx,
				session,
				opts,
				"configure-client-credentials-scopes",
				clientId,
			);
		}
	}

	const effectiveAlgorithm =
		requestedAlgorithm === undefined
			? getClientIdTokenSigningAlg(client)
			: (requestedAlgorithm ?? undefined);
	const updatedMetadata = {
		// Converted without its metadata, which schemaToOAuth would spread onto
		// the client; the effective metadata is passed explicitly below.
		...schemaToOAuth({ ...client, metadata: undefined }),
		...updates,
		id_token_signed_response_alg: effectiveAlgorithm,
		// An update's `metadata` replaces the stored object.
		metadata: updates.metadata ?? parseClientMetadata(client.metadata),
	};
	if (clearsBackchannelLogout) {
		updatedMetadata.backchannel_logout_uri = undefined;
		updatedMetadata.backchannel_logout_session_required = undefined;
	}
	if (clearsFrontchannelLogout) {
		updatedMetadata.frontchannel_logout_uri = undefined;
		updatedMetadata.frontchannel_logout_session_required = undefined;
	}
	// A cross-owner update leaves the client's metadata as stored. Metadata
	// document and dynamic clients were validated under their own rules, which
	// a re-check under the managed rules here could reject.
	if (!isCrossOwnerServerConfiguration) {
		await checkOAuthClient(updatedMetadata, opts, {
			ctx,
			registrationSource: client.clientDiscoveryId
				? "clientMetadataDocument"
				: undefined,
			clientDiscoveryId: client.clientDiscoveryId ?? undefined,
			hasClientSecret: Boolean(client.clientSecret),
			skipSigningAvailabilityCheck: requestedAlgorithm === undefined,
		});
	} else if (rawClientCredentialsScopes !== undefined && client.jwksUri) {
		await assertClientRegistrationJwksUri(client.jwksUri, opts, {
			ctx,
			clientId: client.clientId,
			isClientMetadataDocument: !!client.clientDiscoveryId,
			clientDiscoveryId: client.clientDiscoveryId ?? undefined,
		});
	}
	if (
		isCrossOwnerServerConfiguration &&
		enableEndSession &&
		!client.enableEndSession
	) {
		// Granting logout to a client the caller does not own holds its stored
		// post-logout URIs to the origin rule registration applies on a grant.
		assertEndSessionClientOrigins({
			clientId: client.clientId,
			redirectUris: client.redirectUris ?? undefined,
			postLogoutRedirectUris: client.postLogoutRedirectUris ?? undefined,
			isMetadataDocument: !!client.clientDiscoveryId,
		});
	}
	// An owner cannot add a logout target that authorization would not
	// redirect to; entries already stored, such as an admin's, are kept.
	if (
		!settings?.admin &&
		client.enableEndSession &&
		updates.post_logout_redirect_uris
	) {
		const stored = client.postLogoutRedirectUris ?? [];
		assertPostLogoutRedirectOrigins(
			updates.post_logout_redirect_uris.filter(
				(uri: string) => !stored.includes(uri),
			),
			updatedMetadata.redirect_uris ?? [],
			"its redirect_uris",
		);
	}

	// Clear obsolete auth material when switching auth methods
	const schemaUpdates: Record<string, unknown> = {
		...oauthToSchema(updates),
	};
	// 0 means the secret never expires, so clear any stored expiry
	if (updates.client_secret_expires_at === 0) schemaUpdates.expiresAt = null;
	// A client created before sectors were stored keeps deriving its sector
	// from its redirect URI host, so only recompute a stored sector.
	if (updates.redirect_uris && client.sectorIdentifier) {
		schemaUpdates.sectorIdentifier = deriveSectorIdentifier(
			client.clientId,
			updates.redirect_uris,
		);
	}
	if (clearsBackchannelLogout) {
		schemaUpdates.backchannelLogoutUri = null;
		schemaUpdates.backchannelLogoutSessionRequired = null;
	}
	if (clearsFrontchannelLogout) {
		schemaUpdates.frontchannelLogoutUri = null;
		schemaUpdates.frontchannelLogoutSessionRequired = null;
	}
	if (updates.metadata !== undefined || requestedAlgorithm !== undefined) {
		schemaUpdates.metadata =
			toStoredClientMetadata(
				updates.metadata === undefined
					? parseClientMetadata(client.metadata)
					: stripReservedOAuthClientMetadataExtensions(updates.metadata),
				effectiveAlgorithm,
				client.clientDiscoveryId
					? getClientMetadataDocumentValidatedAt(client)
					: undefined,
			) ?? null;
	}
	if (clientCredentialsScopes !== undefined) {
		schemaUpdates.clientCredentialsScopes = clientCredentialsScopes;
	} else if (
		(updates.grant_types !== undefined ||
			updates.token_endpoint_auth_method !== undefined) &&
		(!finalGrantTypes.includes("client_credentials") ||
			finalTokenEndpointAuthMethod === "none")
	) {
		schemaUpdates.clientCredentialsScopes = [];
	}
	if (updates.token_endpoint_auth_method) {
		if (updates.token_endpoint_auth_method === "private_key_jwt") {
			schemaUpdates.clientSecret = null;
		} else {
			schemaUpdates.jwks = null;
			schemaUpdates.jwksUri = null;
			// Generate a new secret when switching away from private_key_jwt
			// to prevent clients from being stuck without credentials
			if (!schemaUpdates.clientSecret) {
				const rawSecret =
					opts.generateClientSecret?.() ||
					generateRandomString(32, "a-z", "A-Z");
				schemaUpdates.clientSecret = await storeClientSecret(
					ctx,
					opts,
					rawSecret,
				);
			}
		}
	}

	if (!client.clientDiscoveryId) {
		schemaUpdates.updatedAt = new Date(Math.floor(Date.now() / 1000) * 1000);
	}
	const updatedClient = await updateOAuthClientRow(
		ctx.context.adapter,
		opts.schema?.oauthClient?.modelName ?? "oauthClient",
		[{ field: "clientId", value: clientId }],
		client,
		schemaUpdates,
	);
	if (!updatedClient) return null;
	// Never return @internal client_secret
	const res = schemaToOAuth(updatedClient);
	res.client_secret = undefined;
	if (settings?.admin) {
		return {
			...res,
			client_credentials_scopes: [
				...(updatedClient.clientCredentialsScopes ?? []),
			],
		};
	}
	return res;
}

export async function rotateClientSecretEndpoint(
	ctx: GenericEndpointContext & { body: { client_id: string } },
	opts: OAuthOptions<Scope[]>,
) {
	const session = await getSessionFromCtx(ctx);
	await assertClientPrivileges(
		ctx,
		session,
		opts,
		"rotate",
		ctx.body.client_id,
	);
	if (!session) throw new APIError("UNAUTHORIZED");

	const clientId = ctx.body.client_id;
	assertNotTrustedClient(opts, clientId);

	for (let attempt = 0; attempt < MAX_CLIENT_UPDATE_ATTEMPTS; attempt++) {
		const rotated = await tryRotateClientSecret(ctx, opts, session);
		if (rotated) return rotated;
	}
	throw new APIError("CONFLICT", {
		error_description: "client changed during secret rotation",
		error: "invalid_client",
	});
}

async function tryRotateClientSecret(
	ctx: GenericEndpointContext & { body: { client_id: string } },
	opts: OAuthOptions<Scope[]>,
	session: NonNullable<Awaited<ReturnType<typeof getSessionFromCtx>>>,
) {
	const clientId = ctx.body.client_id;
	const client = await getClient(ctx, opts, clientId);
	if (!client) {
		throw new APIError("NOT_FOUND", {
			error_description: "client not found",
			error: "not_found",
		});
	}

	if (client.userId) {
		if (client.userId !== session.user.id) throw new APIError("UNAUTHORIZED");
	} else if (client.referenceId && opts.clientReference) {
		if (client.referenceId !== (await opts.clientReference(session)))
			throw new APIError("UNAUTHORIZED");
	} else {
		throw new APIError("UNAUTHORIZED");
	}

	if (isPublicClient(client) || !client.clientSecret) {
		throw new APIError("BAD_REQUEST", {
			error_description:
				"secret rotation is only available for clients using client_secret authentication",
			error: "invalid_client",
		});
	}

	const clientSecret =
		opts.generateClientSecret?.() || generateRandomString(32, "a-z", "A-Z");
	const storedClientSecret = clientSecret
		? await storeClientSecret(ctx, opts, clientSecret)
		: undefined;
	const updatedClient = await updateOAuthClientRow(
		ctx.context.adapter,
		opts.schema?.oauthClient?.modelName ?? "oauthClient",
		[{ field: "clientId", value: clientId }],
		client,
		{
			clientSecret: storedClientSecret,
			updatedAt: new Date(Math.floor(Date.now() / 1000) * 1000),
		},
	);
	if (!updatedClient) return null;

	return schemaToOAuth({
		...updatedClient,
		clientSecret: (opts.prefix?.clientSecret ?? "") + clientSecret,
	});
}

/**
 * The write is guarded on the exact key set the assertion was verified against.
 * A concurrent rotation changes that value, so the stale request loses instead
 * of overwriting a newer key set.
 *
 * @see https://datatracker.ietf.org/doc/html/rfc7523#section-3
 */
export async function rotateClientKeysEndpoint(
	ctx: GenericEndpointContext & {
		body: {
			client_assertion: string;
			client_assertion_type: string;
			jwks: ClientJwks;
		};
	},
	opts: OAuthOptions<Scope[]>,
): Promise<{ client_id: string; jwks: ClientJwks }> {
	if (!opts.allowClientKeyRotation) {
		throw new APIError("FORBIDDEN", {
			error: "access_denied",
			error_description: "Client key rotation is disabled",
		});
	}
	const { body } = ctx;
	assertValidClientJwks(body.jwks);

	const { client } = await verifyClientAssertion(
		ctx,
		opts,
		body.client_assertion,
		body.client_assertion_type,
		undefined,
		// Without the request, so the audience stays the fixed endpoint path; this
		// still drops a trailing slash from `baseURL`.
		getEndpointUrl(
			{ context: ctx.context, request: undefined },
			"/oauth2/client/rotate-keys",
		),
		{
			endpointAudienceOnly: true,
			assertClient: (candidate) => assertRotatable(opts, candidate),
		},
	);

	const adapter = ctx.context.adapter;
	const model = opts.schema?.oauthClient?.modelName ?? "oauthClient";
	const where = [
		{ field: "clientId", value: client.clientId },
		{ field: "jwks", value: client.jwks! },
		{ field: "tokenEndpointAuthMethod", value: "private_key_jwt" },
	];
	const changes = { jwks: JSON.stringify(body.jwks), updatedAt: new Date() };
	for (let attempt = 0; attempt < MAX_CLIENT_UPDATE_ATTEMPTS; attempt++) {
		const current = attempt
			? await adapter.findOne<SchemaClient<Scope[]>>({ model, where })
			: client;
		if (
			!current ||
			current.disabled ||
			current.jwksUri ||
			current.clientDiscoveryId
		) {
			break;
		}
		if (await updateOAuthClientRow(adapter, model, where, current, changes)) {
			return { client_id: client.clientId, jwks: body.jwks };
		}
	}

	throw new APIError("CONFLICT", {
		error: "invalid_request",
		error_description:
			"client keys changed while rotating; retry with a fresh client assertion",
	});
}

function assertRotatable(
	opts: OAuthOptions<Scope[]>,
	client: SchemaClient<Scope[]>,
) {
	assertNotTrustedClient(opts, client.clientId);
	if (client.clientDiscoveryId || client.jwksUri || !client.jwks) {
		throw new APIError("BAD_REQUEST", {
			error: "invalid_client",
			error_description:
				"client keys are not stored inline; rotate them where the client publishes them",
		});
	}
}
