import { createHash } from "node:crypto";
import { DatabaseSync } from "node:sqlite";
import type { GenericEndpointContext } from "@better-auth/core";
import type { DBAdapter } from "@better-auth/core/db/adapter";
import { memoryAdapter } from "@better-auth/memory-adapter";
import { APIError } from "better-auth/api";
import { generateRandomString } from "better-auth/crypto";
import { getMigrations } from "better-auth/db/migration";
import {
	authorizationCodeRequest,
	createAuthorizationURL,
} from "better-auth/oauth2";
import type { JWKOptions, Jwk, JwtOptions } from "better-auth/plugins/jwt";
import { jwt, signJWT } from "better-auth/plugins/jwt";
import { getTestInstance } from "better-auth/test";
import type { JWTPayload } from "jose";
import {
	base64url,
	createLocalJWKSet,
	decodeJwt,
	decodeProtectedHeader,
	exportJWK,
	generateKeyPair,
	jwtVerify,
} from "jose";
import { afterEach, describe, expect, it, vi } from "vitest";
import { oauthProviderClient } from "./client";
import { toStoredClientMetadata } from "./client-metadata";
import { oidcServerMetadata, resolveOidcServerMetadata } from "./index";
import { oauthProvider } from "./oauth";
import { registerClientMetadataDocument } from "./register";
import type { OAuthOptions, SchemaClient, Scope } from "./types";
import type { OAuthClient } from "./types/oauth";

const authServerBaseUrl = "http://localhost:3000";
const redirectUri = "http://localhost:5000/api/auth/oauth2/callback/test";
/** Dynamic registration defaults to a web client, which needs HTTPS. */
const webRedirectUri = "https://rp.example.com/callback";

const mlDsaConfig = await generateKeyPair("ML-DSA-65", {
	extractable: true,
}).then(
	// The installed JWT plugin delegates key generation to jose, even on
	// versions whose public configuration type predates this algorithm.
	() => ({ alg: "ML-DSA-65" }) as unknown as JWKOptions,
	() => undefined,
);

const HASH_BY_ALG: Record<
	string,
	{ algorithm: string; outputLength?: number }
> = {
	RS256: { algorithm: "sha256" },
	ES256: { algorithm: "sha256" },
	EdDSA: { algorithm: "sha512" },
	Ed448: { algorithm: "shake256", outputLength: 114 },
	"ML-DSA-65": { algorithm: "shake256", outputLength: 64 },
};

function leftHalfHash(value: string, alg: string) {
	const { algorithm, outputLength } = HASH_BY_ALG[alg]!;
	const digest = createHash(
		algorithm,
		outputLength ? { outputLength } : undefined,
	)
		.update(value)
		.digest();
	return digest.subarray(0, digest.length / 2).toString("base64url");
}

function encodeJwtPart(value: object) {
	return base64url.encode(new TextEncoder().encode(JSON.stringify(value)));
}

async function usePostgresJsonMetadata(context: {
	options: GenericEndpointContext["context"]["options"];
}) {
	const database = context.options.database;
	if (!database || !("db" in database)) {
		throw new Error("Expected a PostgreSQL test database");
	}
	await database.db.schema
		.alterTable("oauthClient")
		.alterColumn("metadata", (column) => column.setDataType("json"))
		.execute();
}

type ClientBody = Omit<Partial<OAuthClient>, "application_type"> & {
	metadata?: Record<string, unknown>;
};

async function createProvider(
	jwtOptions: JwtOptions | undefined,
	providerOptions: Partial<OAuthOptions<Scope[]>> = {},
	provisionAdditionalKeys = true,
	testWith: "sqlite" | "postgres" = "sqlite",
) {
	const log = vi.fn<(...args: unknown[]) => void>();
	const instance = await getTestInstance(
		{
			baseURL: authServerBaseUrl,
			trustedOrigins: ["https://rp.example.com"],
			logger: { level: "warn", log },
			plugins: [
				...(jwtOptions ? [jwt(jwtOptions)] : []),
				oauthProvider({
					loginPage: "/login",
					consentPage: "/consent",
					allowDynamicClientRegistration: true,
					...providerOptions,
				}),
			],
		},
		{ testWith, clientOptions: { plugins: [oauthProviderClient()] } },
	);
	const { auth, client } = instance;
	const { headers } = await instance.signInWithTestUser();
	const context = await auth.$context;
	if (
		provisionAdditionalKeys &&
		jwtOptions &&
		!jwtOptions.adapter &&
		!jwtOptions.jwt?.sign
	) {
		for (const { alg } of jwtOptions.jwks?.keyPairConfigs ?? []) {
			await signJWT({ context } as GenericEndpointContext, {
				options: jwtOptions,
				payload: {},
				signingAlgorithm: alg,
			});
		}
	}

	async function createClient(body: ClientBody = {}) {
		const created = await auth.api.adminCreateOAuthClient({
			headers,
			body: {
				redirect_uris: [redirectUri],
				application_type: "native",
				skip_consent: true,
				...body,
			},
		});
		return created!;
	}

	async function authorize(
		oauthClient: { client_id: string; client_secret?: string },
		scopes = ["openid", "profile"],
		resource?: string,
	) {
		const clientOptions = {
			clientId: oauthClient.client_id,
			clientSecret: oauthClient.client_secret!,
			redirectURI: redirectUri,
		};
		const codeVerifier = generateRandomString(32);
		const url = await createAuthorizationURL({
			id: "test",
			options: clientOptions,
			redirectURI: "",
			authorizationEndpoint: `${authServerBaseUrl}/api/auth/oauth2/authorize`,
			state: "id-token-alg",
			scopes,
			codeVerifier,
			additionalParams: resource ? { resource } : undefined,
		});
		let callbackUrl = "";
		await client.$fetch(url.toString(), {
			headers,
			onError(ctx) {
				callbackUrl = ctx.response.headers.get("Location") || "";
			},
		});
		const code = new URL(callbackUrl).searchParams.get("code")!;
		const { body, headers: tokenHeaders } = await authorizationCodeRequest({
			authentication: "basic",
			code,
			codeVerifier,
			redirectURI: redirectUri,
			options: clientOptions,
			resource,
		});
		return () =>
			client.$fetch<{
				access_token: string;
				id_token: string;
			}>("/oauth2/token", { method: "POST", body, headers: tokenHeaders });
	}

	async function issueTokens(oauthClient: Parameters<typeof authorize>[0]) {
		return (await authorize(oauthClient))();
	}

	async function readStoredClient(clientId: string) {
		return context.adapter.findOne<SchemaClient<Scope[]>>({
			model: "oauthClient",
			where: [{ field: "clientId", value: clientId }],
		});
	}

	async function verifyIdToken(idToken: string, alg: string) {
		const { keys } = await auth.api.getJwks();
		return jwtVerify(idToken, createLocalJWKSet({ keys }), {
			algorithms: [alg],
		});
	}

	return {
		...instance,
		headers,
		context,
		log,
		createClient,
		authorize,
		issueTokens,
		readStoredClient,
		verifyIdToken,
	};
}

function parseMetadata(metadata: unknown): Record<string, unknown> {
	if (!metadata) return {};
	return typeof metadata === "string"
		? JSON.parse(metadata)
		: (metadata as Record<string, unknown>);
}

/**
 * @see https://openid.net/specs/openid-connect-registration-1_0.html#ClientMetadata
 * @see https://openid.net/specs/openid-connect-core-1_0.html#IDTokenValidation
 */
describe("id_token_signed_response_alg", () => {
	const builtInSigner: JwtOptions = {
		jwks: {
			keyPairConfig: { alg: "RS256" },
			keyPairConfigs: [{ alg: "EdDSA" }, ...(mlDsaConfig ? [mlDsaConfig] : [])],
		},
	};

	describe("ID tokens", () => {
		async function expectPinnedToken(alg: string) {
			const provider = await createProvider(builtInSigner);
			const pinned = await provider.createClient({
				id_token_signed_response_alg: alg,
			});
			const unpinned = await provider.createClient();

			const { data } = await provider.issueTokens(pinned);
			const { payload, protectedHeader } = await provider.verifyIdToken(
				data!.id_token,
				alg,
			);
			expect(protectedHeader.alg).toBe(alg);
			expect(payload.at_hash).toBe(leftHalfHash(data!.access_token, alg));
			expect(payload.c_hash).toBeUndefined();

			const { data: defaultData } = await provider.issueTokens(unpinned);
			expect(decodeProtectedHeader(defaultData!.id_token).alg).toBe("RS256");
			expect(decodeJwt(defaultData!.id_token).c_hash).toBeUndefined();
		}

		it.each(["RS256", "EdDSA"])(
			"signs ID tokens and hashes with the client's registered %s key",
			expectPinnedToken,
		);

		it.skipIf(!mlDsaConfig)(
			"signs ID tokens and hashes with the client's registered ML-DSA-65 key",
			() => expectPinnedToken("ML-DSA-65"),
		);

		it("signs with the primary key when the client registered no algorithm", async () => {
			const provider = await createProvider(builtInSigner);
			const oauthClient = await provider.createClient();

			const { data } = await provider.issueTokens(oauthClient);

			expect(oauthClient.id_token_signed_response_alg).toBeUndefined();
			expect(decodeProtectedHeader(data!.id_token).alg).toBe("RS256");
			expect(decodeJwt(data!.id_token).at_hash).toBe(
				leftHalfHash(data!.access_token, "RS256"),
			);
		});

		it("keeps the code redeemable when the registered algorithm is unavailable", async () => {
			const provider = await createProvider(builtInSigner);
			const oauthClient = await provider.createClient();
			await provider.context.adapter.update({
				model: "oauthClient",
				where: [{ field: "clientId", value: oauthClient.client_id }],
				update: { metadata: toStoredClientMetadata(undefined, "PS384") },
			});

			const exchange = await provider.authorize(oauthClient);
			const log = vi
				.spyOn(provider.context.logger, "error")
				.mockImplementation(() => {});
			const countTokens = () =>
				provider.context.adapter.count({ model: "oauthAccessToken" });
			const before = await countTokens();
			const { data, error } = await exchange();

			expect(data).toBeNull();
			expect(error).toMatchObject({
				status: 500,
				error: "server_error",
			});
			expect(log).toHaveBeenCalledWith(
				"Registered ID token signing algorithm is unavailable",
				{ signingAlgorithm: "PS384" },
			);
			expect(await countTokens()).toBe(before);

			await provider.auth.api.adminUpdateOAuthClient({
				headers: provider.headers,
				body: {
					client_id: oauthClient.client_id,
					update: { id_token_signed_response_alg: null },
				},
			});
			const redeemed = await exchange();
			expect(decodeProtectedHeader(redeemed.data!.id_token).alg).toBe("RS256");
			expect(await countTokens()).toBe(before + 1);
		});

		it("keeps the code redeemable after an additional signing key is withdrawn", async () => {
			const { publicKey, privateKey } = await generateKeyPair("ES256", {
				extractable: true,
			});
			const key = {
				id: "operator-es256",
				alg: "ES256" as const,
				createdAt: new Date(),
				publicKey: JSON.stringify(await exportJWK(publicKey)),
				privateKey: JSON.stringify(await exportJWK(privateKey)),
			};
			const keys: Jwk[] = [key];
			const createJwk = vi.fn(async (data: Omit<Jwk, "id">) => {
				const created = { ...data, id: "automatic-key" };
				keys.push(created);
				return created;
			});
			const provider = await createProvider({
				jwks: {
					keyPairConfig: { alg: "EdDSA" },
					keyPairConfigs: [{ alg: "ES256" }],
					disablePrivateKeyEncryption: true,
				},
				adapter: { getJwks: async () => keys, createJwk },
			});
			const client = await provider.createClient({
				id_token_signed_response_alg: "ES256",
				backchannel_logout_uri: "https://rp.example.com/logout",
			});
			const scopes = ["openid", "offline_access"];
			const initial = await (await provider.authorize(client, scopes))();
			expect(decodeProtectedHeader(initial.data!.id_token).kid).toBe(key.id);

			const exchange = await provider.authorize(client, scopes);
			const adapter = provider.context.adapter;
			keys.pop();
			await expect(exchange()).resolves.toMatchObject({
				error: {
					status: 500,
					error: "server_error",
					error_description: "The provider could not sign the ID token",
				},
			});
			expect(createJwk).not.toHaveBeenCalled();
			expect(await adapter.count({ model: "oauthAccessToken" })).toBe(1);
			expect(await adapter.count({ model: "oauthRefreshToken" })).toBe(1);

			keys.push(key);
			const redeemed = await exchange();
			const { protectedHeader } = await provider.verifyIdToken(
				redeemed.data!.id_token,
				"ES256",
			);
			expect(protectedHeader.kid).toBe(key.id);
			await expect(exchange()).resolves.toMatchObject({
				error: { status: 400, error: "invalid_grant" },
			});

			keys.pop();
			const fetch = vi
				.spyOn(globalThis, "fetch")
				.mockResolvedValue(new Response(null, { status: 200 }));
			await provider.auth.api.signOut({ headers: provider.headers });
			expect(provider.log).toHaveBeenCalledWith(
				"warn",
				"back-channel logout signing key is unavailable",
				{ clientId: client.client_id, signingAlgorithm: "ES256" },
			);
			expect(createJwk).not.toHaveBeenCalled();
			expect(fetch).not.toHaveBeenCalled();
		});
	});

	describe("registration", () => {
		it("advertises every algorithm a client can register", async () => {
			const provider = await createProvider(builtInSigner);
			const metadata = await provider.auth.api.getOpenIdConfig();
			const advertised = metadata.id_token_signing_alg_values_supported;

			expect(advertised).toEqual([
				"RS256",
				"EdDSA",
				...(mlDsaConfig ? ["ML-DSA-65"] : []),
			]);
			for (const alg of advertised) {
				const registered = await provider.auth.api.registerOAuthClient({
					headers: provider.headers,
					body: {
						redirect_uris: [webRedirectUri],
						id_token_signed_response_alg: alg,
					},
				});
				expect(registered.id_token_signed_response_alg).toBe(alg);
				expect(
					await provider.readStoredClient(registered.client_id),
				).toMatchObject({
					metadataRevision: 0,
				});
			}
		});

		it.each(["PS256", "none", "HS256"])(
			"rejects %s in dynamic registration with invalid_client_metadata",
			async (alg) => {
				const provider = await createProvider(builtInSigner);

				await expect(
					provider.auth.api.registerOAuthClient({
						headers: provider.headers,
						body: {
							redirect_uris: [webRedirectUri],
							id_token_signed_response_alg: alg,
						},
					}),
				).rejects.toMatchObject({
					status: "BAD_REQUEST",
					body: {
						error: "invalid_client_metadata",
						error_description: expect.stringContaining(`"${alg}"`),
					},
				});
			},
		);

		it.each([[""], [42], [["EdDSA"]], [" EdDSA "]])(
			"rejects non-exact algorithm values in all client registration and update paths (%j)",
			async (value) => {
				const provider = await createProvider(builtInSigner);
				const created = await provider.createClient();
				const pin = { id_token_signed_response_alg: value };
				const headers = new Headers(provider.headers);
				headers.set("Content-Type", "application/json");
				for (const [path, body] of [
					["/oauth2/register", { redirect_uris: [webRedirectUri], ...pin }],
					[
						"/oauth2/update-client",
						{ client_id: created.client_id, update: pin },
					],
				] as const) {
					const response = await provider.auth.handler(
						new Request(`${authServerBaseUrl}/api/auth${path}`, {
							method: "POST",
							headers,
							body: JSON.stringify(body),
						}),
					);
					expect(response.status, path).toBe(400);
					expect(await response.json()).toMatchObject({
						error: "invalid_client_metadata",
					});
				}
				await expect(
					provider.auth.api.adminUpdateOAuthClient({
						headers,
						body: {
							client_id: created.client_id,
							update: { id_token_signed_response_alg: value as string },
						},
					}),
				).rejects.toMatchObject({
					status: "BAD_REQUEST",
					body: { error: "invalid_client_metadata" },
				});
			},
		);

		it("stores the algorithm as a reserved field and returns it on readback", async () => {
			const provider = await createProvider(builtInSigner);
			const created = await provider.createClient({
				id_token_signed_response_alg: "EdDSA",
				metadata: { tenant: "acme" },
			});

			const stored = await provider.readStoredClient(created.client_id);
			const readback = await provider.auth.api.getOAuthClient({
				headers: provider.headers,
				query: { client_id: created.client_id },
			});

			expect(created.id_token_signed_response_alg).toBe("EdDSA");
			expect(parseMetadata(stored?.metadata)).toEqual({
				tenant: "acme",
				metadata: { id_token_signed_response_alg: "EdDSA" },
			});
			expect(readback).toMatchObject({
				id_token_signed_response_alg: "EdDSA",
				tenant: "acme",
			});
		});

		it("ignores the algorithm when it arrives inside opaque metadata", async () => {
			const provider = await createProvider(builtInSigner);
			const created = await provider.createClient({
				metadata: {
					id_token_signed_response_alg: "EdDSA",
					metadata: { id_token_signed_response_alg: "EdDSA" },
				},
			});

			const { data } = await provider.issueTokens(created);

			expect(created.id_token_signed_response_alg).toBeUndefined();
			expect(
				parseMetadata(
					(await provider.readStoredClient(created.client_id))?.metadata,
				),
			).toEqual({});
			expect(decodeProtectedHeader(data!.id_token).alg).toBe("RS256");

			const legacyMetadata = {
				id_token_signed_response_alg: "EdDSA",
				"better-auth:id_token_signed_response_alg": "other",
			};
			await provider.context.adapter.update({
				model: "oauthClient",
				where: [{ field: "clientId", value: created.client_id }],
				update: { metadata: legacyMetadata },
			});
			const legacy = await provider.issueTokens(created);
			expect(decodeProtectedHeader(legacy.data!.id_token).alg).toBe("RS256");
			const readback = await provider.auth.api.getOAuthClient({
				headers: provider.headers,
				query: { client_id: created.client_id },
			});
			expect(readback?.id_token_signed_response_alg).toBeUndefined();
			expect(readback).toHaveProperty(
				["better-auth:id_token_signed_response_alg"],
				"other",
			);
		});

		it("updates the algorithm and keeps it across metadata-only updates", async () => {
			const provider = await createProvider(builtInSigner);
			const created = await provider.createClient({
				metadata: { tenant: "acme" },
			});

			const pinned = await provider.auth.api.adminUpdateOAuthClient({
				headers: provider.headers,
				body: {
					client_id: created.client_id,
					update: { id_token_signed_response_alg: "EdDSA" },
				},
			});
			const renamed = await provider.auth.api.adminUpdateOAuthClient({
				headers: provider.headers,
				body: {
					client_id: created.client_id,
					update: { metadata: { tenant: "globex" } },
				},
			});
			const { data } = await provider.issueTokens(created);

			expect(pinned).toMatchObject({
				id_token_signed_response_alg: "EdDSA",
				tenant: "acme",
			});
			expect(renamed).toMatchObject({
				id_token_signed_response_alg: "EdDSA",
				tenant: "globex",
			});
			expect(decodeProtectedHeader(data!.id_token).alg).toBe("EdDSA");
			await expect(
				provider.auth.api.adminUpdateOAuthClient({
					headers: provider.headers,
					body: {
						client_id: created.client_id,
						update: { id_token_signed_response_alg: "ES512" },
					},
				}),
			).rejects.toMatchObject({
				body: { error: "invalid_client_metadata" },
			});
			await expect(
				provider.auth.api.adminUpdateOAuthClient({
					headers: provider.headers,
					body: {
						client_id: created.client_id,
						update: { id_token_signed_response_alg: "" },
					},
				}),
			).rejects.toMatchObject({
				body: { error: "invalid_client_metadata" },
			});
			const cleared = await provider.auth.api.adminUpdateOAuthClient({
				headers: provider.headers,
				body: {
					client_id: created.client_id,
					update: { id_token_signed_response_alg: null },
				},
			});
			expect(cleared?.id_token_signed_response_alg).toBeUndefined();
			const unpinned = await provider.issueTokens(created);
			expect(decodeProtectedHeader(unpinned.data!.id_token).alg).toBe("RS256");
		});

		it("allows client updates after the pinned signing key is withdrawn", async () => {
			const provider = await createProvider({
				jwks: {
					keyPairConfig: { alg: "RS256" },
					keyPairConfigs: [{ alg: "ES256" }],
				},
			});
			const pinned = await provider.createClient({
				id_token_signed_response_alg: "ES256",
			});
			const unpinned = await provider.createClient();
			await provider.context.adapter.deleteMany({
				model: "jwks",
				where: [{ field: "alg", value: "ES256" }],
			});

			await expect(
				provider.auth.api.adminUpdateOAuthClient({
					headers: provider.headers,
					body: { client_id: pinned.client_id, update: { disabled: true } },
				}),
			).resolves.toMatchObject({ id_token_signed_response_alg: "ES256" });
			expect(await provider.readStoredClient(pinned.client_id)).toMatchObject({
				disabled: true,
			});

			await expect(
				provider.auth.api.updateOAuthClient({
					headers: provider.headers,
					body: {
						client_id: pinned.client_id,
						update: { client_name: "Renamed client" },
					},
				}),
			).resolves.toMatchObject({
				client_name: "Renamed client",
				id_token_signed_response_alg: "ES256",
			});

			await expect(
				provider.auth.api.adminUpdateOAuthClient({
					headers: provider.headers,
					body: {
						client_id: unpinned.client_id,
						update: { id_token_signed_response_alg: "ES256" },
					},
				}),
			).rejects.toMatchObject({
				statusCode: 400,
				body: { error: "invalid_client_metadata" },
			});
		});

		it("validates the effective signing algorithm on client updates", async () => {
			const validatedAlgorithms: (string | undefined)[] = [];
			const provider = await createProvider(builtInSigner, {
				extensions: [
					{
						clientMetadata: {
							validate: ({ client }) => {
								validatedAlgorithms.push(client.id_token_signed_response_alg);
							},
						},
					},
				],
			});
			const pinned = await provider.createClient({
				id_token_signed_response_alg: "EdDSA",
			});
			validatedAlgorithms.length = 0;

			const renamed = await provider.auth.api.updateOAuthClient({
				headers: provider.headers,
				body: {
					client_id: pinned.client_id,
					update: { client_name: "Renamed client" },
				},
			});
			expect(renamed).toMatchObject({
				client_name: "Renamed client",
				id_token_signed_response_alg: "EdDSA",
			});
			expect(validatedAlgorithms).toEqual(["EdDSA"]);

			const cleared = await provider.auth.api.adminUpdateOAuthClient({
				headers: provider.headers,
				body: {
					client_id: pinned.client_id,
					update: { id_token_signed_response_alg: null },
				},
			});
			expect(cleared?.id_token_signed_response_alg).toBeUndefined();
			expect(validatedAlgorithms).toEqual(["EdDSA", undefined]);
		});

		it("updates PostgreSQL json client metadata repeatedly", async () => {
			const provider = await createProvider(
				builtInSigner,
				{},
				true,
				"postgres",
			);
			await usePostgresJsonMetadata(provider.context);
			const created = await provider.createClient({
				id_token_signed_response_alg: "EdDSA",
			});

			for (const note of ["first", "second"]) {
				const updated = await provider.auth.api.adminUpdateOAuthClient({
					headers: provider.headers,
					body: {
						client_id: created.client_id,
						update: { metadata: { note } },
					},
				});
				expect(updated).toMatchObject({
					note,
					id_token_signed_response_alg: "EdDSA",
				});
				expect(updated).not.toHaveProperty("metadataRevision");
			}
			expect(
				parseMetadata(
					(await provider.readStoredClient(created.client_id))?.metadata,
				),
			).toMatchObject({
				note: "second",
				metadata: { id_token_signed_response_alg: "EdDSA" },
			});
		});

		it("updates SQLite client metadata stored as JSON null in one attempt", async () => {
			const provider = await createProvider(builtInSigner);
			const created = await provider.createClient({
				id_token_signed_response_alg: "EdDSA",
			});
			const update = (changes: {
				id_token_signed_response_alg: string | null;
			}) =>
				provider.auth.api.adminUpdateOAuthClient({
					headers: provider.headers,
					body: { client_id: created.client_id, update: changes },
				});
			await update({ id_token_signed_response_alg: null });
			expect(
				(await provider.readStoredClient(created.client_id))?.metadata,
			).toBeNull();
			await expect(
				provider.context.adapter.findOne({
					model: "oauthClient",
					where: [
						{ field: "clientId", value: created.client_id },
						{ field: "metadata", value: null },
					],
				}),
			).resolves.toMatchObject({ clientId: created.client_id, metadata: null });

			const write = vi.spyOn(provider.context.adapter, "incrementOne");
			await expect(
				update({ id_token_signed_response_alg: "EdDSA" }),
			).resolves.toMatchObject({ id_token_signed_response_alg: "EdDSA" });
			expect(write).toHaveBeenCalledOnce();
		});

		it("defaults the SQLite revision to zero on fresh and upgraded tables", async () => {
			using database = new DatabaseSync(":memory:");
			const config = {
				database,
				plugins: [
					oauthProvider({ loginPage: "/login", consentPage: "/consent" }),
				],
			};
			const fresh = await getMigrations(config);
			await fresh.runMigrations();
			database
				.prepare(
					'INSERT INTO "oauthClient" (id, "clientId", "redirectUris") VALUES (?, ?, ?)',
				)
				.run("client-1", "client-1", "[]");
			const readRevision = () =>
				database.prepare('SELECT "metadataRevision" FROM "oauthClient"').get();
			expect(readRevision()).toMatchObject({ metadataRevision: 0 });

			database.exec('ALTER TABLE "oauthClient" DROP COLUMN "metadataRevision"');
			await (await getMigrations(config)).runMigrations();
			expect(readRevision()).toMatchObject({ metadataRevision: 0 });
		});

		it("advances the client revision on owner updates, admin updates, and secret rotations", async () => {
			const provider = await createProvider(builtInSigner);
			const { client_id } = await provider.createClient();
			const { api } = provider.auth;
			const { headers } = provider;
			const revision = async () =>
				(await provider.readStoredClient(client_id))?.metadataRevision;
			expect(await revision()).toBe(0);

			await expect(
				api.updateOAuthClient({
					headers,
					body: { client_id, update: { client_name: "owner name" } },
				}),
			).resolves.toMatchObject({ client_name: "owner name" });
			expect(await revision()).toBe(1);

			await expect(
				api.adminUpdateOAuthClient({
					headers,
					body: { client_id, update: { client_name: "admin name" } },
				}),
			).resolves.toMatchObject({ client_name: "admin name" });
			expect(await revision()).toBe(2);

			const rotated = await api.rotateClientSecret({
				headers,
				body: { client_id },
			});
			expect(rotated.client_secret).toEqual(expect.any(String));
			expect(rotated).not.toHaveProperty("metadataRevision");
			expect(await revision()).toBe(3);
		});

		it.each(["sqlite", "postgres"] as const)(
			"preserves an admin scope assignment during a pending metadata update on %s",
			async (testWith) => {
				const provider = await createProvider(
					builtInSigner,
					{ scopes: ["openid", "m2m:read"], clientPrivileges: () => true },
					true,
					testWith,
				);
				const { client_id } = await provider.createClient();
				const { adapter } = provider.context;
				const incrementOne = adapter.incrementOne.bind(adapter);
				const writeReady = Promise.withResolvers<void>();
				const resumeUpdate = Promise.withResolvers<void>();
				const write = vi.spyOn(adapter, "incrementOne");
				write.mockImplementationOnce(async (input) => {
					writeReady.resolve();
					await resumeUpdate.promise;
					return incrementOne(input);
				});
				const pending = provider.auth.api.adminUpdateOAuthClient({
					headers: provider.headers,
					body: { client_id, update: { metadata: { note: "updated" } } },
				});
				try {
					await Promise.race([writeReady.promise, pending]);
					expect(write).toHaveBeenCalledOnce();
					await expect(
						provider.auth.api.adminUpdateOAuthClient({
							headers: provider.headers,
							body: {
								client_id,
								update: {
									grant_types: ["authorization_code", "client_credentials"],
									client_credentials_scopes: ["m2m:read"],
								},
							},
						}),
					).resolves.toMatchObject({ client_credentials_scopes: ["m2m:read"] });
				} finally {
					resumeUpdate.resolve();
					await pending;
				}
				expect(await provider.readStoredClient(client_id)).toMatchObject({
					clientCredentialsScopes: ["m2m:read"],
					metadataRevision: 2,
				});
				await expect(pending).resolves.toMatchObject({ note: "updated" });
				expect(write).toHaveBeenCalledTimes(3);
				expect(write.mock.calls[0]?.[0].set).not.toHaveProperty(
					"clientCredentialsScopes",
				);
			},
		);

		it("initializes a missing revision on a legacy row", async () => {
			const provider = await createProvider(builtInSigner);
			const created = await provider.createClient({
				id_token_signed_response_alg: "EdDSA",
			});
			await provider.context.adapter.update({
				model: "oauthClient",
				where: [{ field: "clientId", value: created.client_id }],
				update: { metadataRevision: null },
			});

			await expect(
				provider.auth.api.adminUpdateOAuthClient({
					headers: provider.headers,
					body: {
						client_id: created.client_id,
						update: { metadata: { note: "updated" } },
					},
				}),
			).resolves.toMatchObject({
				note: "updated",
				id_token_signed_response_alg: "EdDSA",
			});
			expect(await provider.readStoredClient(created.client_id)).toMatchObject({
				metadataRevision: 1,
			});
		});

		it("returns a conflict after three conditional writes miss", async () => {
			const provider = await createProvider(builtInSigner);
			const created = await provider.createClient({
				metadata: { note: "old" },
				id_token_signed_response_alg: "EdDSA",
			});
			const before = await provider.readStoredClient(created.client_id);
			const write = vi
				.spyOn(provider.context.adapter, "incrementOne")
				.mockResolvedValue(null);

			const response = await provider.auth.api.adminUpdateOAuthClient({
				asResponse: true,
				headers: provider.headers,
				body: {
					client_id: created.client_id,
					update: { metadata: { note: "new" } },
				},
			});
			expect(response.status).toBe(409);
			expect(await response.json()).toMatchObject({
				error: "invalid_client_metadata",
			});
			expect(write).toHaveBeenCalledTimes(3);
			expect(await provider.readStoredClient(created.client_id)).toEqual(
				before,
			);
		});

		it.each(["sqlite", "postgres"] as const)(
			"preserves a concurrent signing algorithm change during a metadata update on %s",
			async (testWith) => {
				const provider = await createProvider(
					{
						jwks: {
							keyPairConfig: { alg: "EdDSA" },
							keyPairConfigs: [{ alg: "ES256" }],
						},
					},
					{},
					true,
					testWith,
				);
				const created = await provider.createClient({
					metadata: { note: "old" },
					id_token_signed_response_alg: "EdDSA",
				});
				const update = (changes: {
					metadata?: Record<string, unknown>;
					id_token_signed_response_alg?: string;
				}) =>
					provider.auth.api.adminUpdateOAuthClient({
						headers: provider.headers,
						body: { client_id: created.client_id, update: changes },
					});
				const writeReady = Promise.withResolvers<void>();
				const resumeUpdate = Promise.withResolvers<void>();
				const adapter = provider.context.adapter;
				const incrementOne = adapter.incrementOne.bind(adapter);
				const write = vi.spyOn(adapter, "incrementOne");
				write.mockImplementationOnce(async (input) => {
					writeReady.resolve();
					await resumeUpdate.promise;
					return incrementOne(input);
				});
				const pending = update({ metadata: { note: "new" } });
				try {
					await Promise.race([writeReady.promise, pending]);
					expect(write).toHaveBeenCalledOnce();
					await expect(
						update({ id_token_signed_response_alg: "ES256" }),
					).resolves.toMatchObject({
						id_token_signed_response_alg: "ES256",
					});
				} finally {
					resumeUpdate.resolve();
					await pending;
				}

				expect(write).toHaveBeenCalledTimes(3);
				expect(
					parseMetadata(
						(await provider.readStoredClient(created.client_id))?.metadata,
					),
				).toMatchObject({
					note: "new",
					metadata: { id_token_signed_response_alg: "ES256" },
				});
			},
		);

		it.each(["sqlite", "postgres"] as const)(
			"follows a Client ID Metadata Document across refreshes on %s",
			async (testWith) => {
				const provider = await createProvider(
					builtInSigner,
					{},
					true,
					testWith,
				);
				if (testWith === "postgres") {
					await usePostgresJsonMetadata(provider.context);
				}
				const ctx = {
					context: provider.context,
				} as unknown as GenericEndpointContext;
				const opts = { loginPage: "/login", consentPage: "/consent" };
				const clientId = "https://client.example.com/metadata.json";
				const document = {
					client_id: clientId,
					redirect_uris: ["https://client.example.com/callback"],
					token_endpoint_auth_method: "none" as const,
				};
				const register = async (metadata: OAuthClient) =>
					registerClientMetadataDocument(ctx, opts, {
						clientId,
						clientDiscoveryId: "test-discovery",
						metadata,
						existingClient:
							(await provider.readStoredClient(clientId)) ?? undefined,
					});

				const created = await register({
					...document,
					id_token_signed_response_alg: "EdDSA",
				});
				await provider.context.adapter.update({
					model: "oauthClient",
					where: [{ field: "clientId", value: clientId }],
					update: {
						metadata: {
							...parseMetadata(created.client.metadata),
							operatorNote: "kept",
						},
					},
				});
				const refreshed = await register(document);
				expect(created.client.metadataRevision).toBe(0);
				expect(refreshed.client.metadataRevision).toBe(1);

				expect(parseMetadata(created.client.metadata)).toEqual({
					metadata: {
						id_token_signed_response_alg: "EdDSA",
						documentValidatedAt: expect.any(Number),
					},
				});
				expect(parseMetadata(refreshed.client.metadata)).toEqual({
					operatorNote: "kept",
					metadata: { documentValidatedAt: expect.any(Number) },
				});
				await expect(
					register({ ...document, id_token_signed_response_alg: "ES256" }),
				).rejects.toMatchObject({
					body: { error: "invalid_client_metadata" },
				});
			},
		);

		it("offers the built-in primary before provisioning and requires a stored key for other algorithms", async () => {
			const provider = await createProvider(builtInSigner, {}, false);
			const adapter = provider.context.adapter;
			const metadata = await provider.auth.api.getOpenIdConfig();
			expect(metadata.id_token_signing_alg_values_supported).toEqual(["RS256"]);
			await expect(
				provider.auth.api.registerOAuthClient({
					headers: provider.headers,
					body: {
						redirect_uris: [webRedirectUri],
						id_token_signed_response_alg: "EdDSA",
					},
				}),
			).rejects.toMatchObject({ body: { error: "invalid_client_metadata" } });
			const client = await provider.createClient({
				id_token_signed_response_alg: "RS256",
			});
			expect(await adapter.count({ model: "jwks" })).toBe(0);
			const issued = await provider.issueTokens(client);
			expect(decodeProtectedHeader(issued.data!.id_token).alg).toBe("RS256");
			expect(await adapter.count({ model: "jwks" })).toBe(1);
		});

		/** @see https://openid.net/specs/openid-connect-discovery-1_0.html#ProviderMetadata */
		it("caches stored-key discovery results until their retry or refresh interval", async () => {
			const jwtOptions: JwtOptions = {
				jwks: {
					keyPairConfig: { alg: "RS256" },
					keyPairConfigs: [{ alg: "ES256" }],
				},
			};
			const { auth, context } = await createProvider(jwtOptions, {}, false);
			const ctx = { context } as GenericEndpointContext;
			const options = context.getPlugin("oauth-provider")!.options;
			const findMany = vi.spyOn(context.adapter, "findMany");
			const jwksReads = () =>
				findMany.mock.calls.filter(([query]) => query.model === "jwks").length;

			expect(
				oidcServerMetadata(ctx, options).id_token_signing_alg_values_supported,
			).toEqual(["RS256"]);
			vi.useFakeTimers({ toFake: ["Date"] });
			try {
				const initialTime = Date.now();
				expect(await auth.api.getOAuthServerConfig()).toMatchObject({
					id_token_signing_alg_values_supported: ["RS256"],
				});
				expect(jwksReads()).toBe(2);
				await signJWT(ctx, {
					options: jwtOptions,
					payload: {},
					signingAlgorithm: "ES256",
				});
				const readsAfterProvisioning = jwksReads();

				vi.setSystemTime(initialTime + 4_999);
				expect(await auth.api.getOpenIdConfig()).toMatchObject({
					id_token_signing_alg_values_supported: ["RS256"],
				});
				expect(jwksReads()).toBe(readsAfterProvisioning);

				vi.setSystemTime(initialTime + 5_000);
				const metadata = await resolveOidcServerMetadata(ctx, options);
				expect(metadata.id_token_signing_alg_values_supported).toEqual([
					"RS256",
					"ES256",
				]);
				expect(jwksReads()).toBe(readsAfterProvisioning + 1);
				expect(oidcServerMetadata(ctx, options)).toEqual(metadata);
				expect(await auth.api.getOpenIdConfig()).toEqual(metadata);
				expect(jwksReads()).toBe(readsAfterProvisioning + 1);

				await context.adapter.deleteMany({
					model: "jwks",
					where: [{ field: "alg", value: "ES256" }],
				});
				vi.setSystemTime(initialTime + 64_999);
				expect(await auth.api.getOpenIdConfig()).toEqual(metadata);
				vi.setSystemTime(initialTime + 65_000);
				expect(oidcServerMetadata(ctx, options)).toEqual(metadata);
				expect(await auth.api.getOpenIdConfig()).toMatchObject({
					id_token_signing_alg_values_supported: ["RS256"],
				});
			} finally {
				vi.useRealTimers();
			}
		});

		it("omits a configured algorithm when the selected key cannot sign", async () => {
			const provider = await createProvider({
				jwks: {
					keyPairConfig: { alg: "RS256", modulusLength: 1024 },
					keyPairConfigs: [{ alg: "EdDSA" }],
				},
			});
			const metadata = await provider.auth.api.getOpenIdConfig();
			expect(metadata.id_token_signing_alg_values_supported).toEqual(["EdDSA"]);
			await expect(
				provider.createClient({ id_token_signed_response_alg: "RS256" }),
			).rejects.toMatchObject({
				body: { error: "invalid_client_metadata" },
			});
			await expect(
				provider.auth.api.registerOAuthClient({
					headers: provider.headers,
					body: {
						redirect_uris: [webRedirectUri],
						id_token_signed_response_alg: "RS256",
					},
				}),
			).rejects.toMatchObject({
				body: { error: "invalid_client_metadata" },
			});
			expect(await provider.context.adapter.count({ model: "jwks" })).toBe(1);
		});

		it("leaves an operator-managed keyring unchanged after discovery cache expiry and registration", async () => {
			const { publicKey, privateKey } = await generateKeyPair("EdDSA", {
				extractable: true,
			});
			const key = {
				id: "provisioned-eddsa",
				alg: "EdDSA" as const,
				createdAt: new Date(),
				publicKey: JSON.stringify(await exportJWK(publicKey)),
				privateKey: JSON.stringify(await exportJWK(privateKey)),
			};
			const keys: Jwk[] = [key];
			const createJwk = vi.fn(async (data: Omit<Jwk, "id">) => {
				const added = { ...data, id: "created-by-operator" };
				keys.push(added);
				return added;
			});
			const provider = await createProvider({
				jwks: {
					keyPairConfig: { alg: "EdDSA" },
					keyPairConfigs: [{ alg: "RS256" }],
					disablePrivateKeyEncryption: true,
				},
				adapter: { getJwks: async () => keys, createJwk },
			});
			const metadata = await provider.auth.api.getOpenIdConfig();
			expect(metadata.id_token_signing_alg_values_supported).toEqual(["EdDSA"]);
			const now = vi.spyOn(Date, "now").mockReturnValue(Date.now() + 60_001);
			try {
				const discovery = await provider.auth.handler(
					new Request(`${metadata.issuer}/.well-known/openid-configuration`),
				);
				expect(discovery.status).toBe(200);
				expect(await discovery.json()).toMatchObject({
					id_token_signing_alg_values_supported: ["EdDSA"],
				});
			} finally {
				now.mockRestore();
			}
			await expect(
				provider.createClient({ id_token_signed_response_alg: "RS256" }),
			).rejects.toMatchObject({ body: { error: "invalid_client_metadata" } });
			expect(createJwk).not.toHaveBeenCalled();
			expect(keys.map(({ alg }) => alg)).toEqual(["EdDSA"]);
		});

		/** @see https://openid.net/specs/openid-connect-core-1_0.html#IDTokenValidation */
		it("accepts only HS256 without the JWT plugin and signs with the client secret", async () => {
			const provider = await createProvider(undefined, {
				disableJwtPlugin: true,
				storeClientSecret: "encrypted",
			});

			await expect(
				provider.createClient({ id_token_signed_response_alg: "RS256" }),
			).rejects.toMatchObject({
				body: { error: "invalid_client_metadata" },
			});
			await expect(
				provider.auth.api.registerOAuthClient({
					headers: provider.headers,
					body: {
						redirect_uris: [webRedirectUri],
						token_endpoint_auth_method: "none",
						id_token_signed_response_alg: "HS256",
					},
				}),
			).rejects.toMatchObject({
				body: { error: "invalid_client_metadata" },
			});
			const created = await provider.createClient({
				id_token_signed_response_alg: "HS256",
			});
			const { data } = await provider.issueTokens(created);

			expect(
				(await provider.auth.api.getOpenIdConfig())
					.id_token_signing_alg_values_supported,
			).toEqual(["HS256"]);
			expect(provider.context.getPlugin("jwt")).toBeNull();
			await expect(
				jwtVerify(
					data!.id_token,
					new TextEncoder().encode(created.client_secret!),
					{ algorithms: ["HS256"] },
				),
			).resolves.toMatchObject({ protectedHeader: { alg: "HS256" } });
		});
	});

	describe("custom jwt.sign", () => {
		const customSigner = {
			jwks: {
				remoteUrl: `${authServerBaseUrl}/jwks`,
				keyPairConfig: { alg: "RS256" },
				keyPairConfigs: [{ alg: "ES256" }],
			},
		} as const satisfies Pick<JwtOptions, "jwks">;

		/** @see https://openid.net/specs/openid-connect-discovery-1_0.html#ProviderMetadata */
		it("checks each auth instance's signer even when both instances share an adapter", async () => {
			const createAdapter = memoryAdapter({});
			let adapter: DBAdapter | undefined;
			const boot = (jwtOptions: JwtOptions) =>
				getTestInstance(
					{
						baseURL: authServerBaseUrl,
						database: (options) => (adapter ??= createAdapter(options)),
						plugins: [
							jwt(jwtOptions),
							oauthProvider({ loginPage: "/login", consentPage: "/consent" }),
						],
					},
					{ disableTestUser: true },
				);
			const sign = vi.fn(
				(
					payload: JWTPayload,
					_header?: unknown,
					options?: { signingAlgorithm?: string },
				) =>
					`${encodeJwtPart({ alg: options?.signingAlgorithm })}.${encodeJwtPart(payload)}.sig`,
			);
			const first = await boot({ ...customSigner, jwt: { sign } });
			const secondSign = vi.fn(
				(payload: JWTPayload) =>
					`${encodeJwtPart({ alg: "RS256" })}.${encodeJwtPart(payload)}.sig`,
			);
			const second = await boot({
				...customSigner,
				jwt: { sign: secondSign },
			});

			expect((await second.auth.$context).adapter).toBe(
				(await first.auth.$context).adapter,
			);
			expect(await first.auth.api.getOpenIdConfig()).toMatchObject({
				id_token_signing_alg_values_supported: ["RS256", "ES256"],
			});
			expect(await second.auth.api.getOpenIdConfig()).toMatchObject({
				id_token_signing_alg_values_supported: ["RS256"],
			});
			expect(await first.auth.api.getOpenIdConfig()).toMatchObject({
				id_token_signing_alg_values_supported: ["RS256", "ES256"],
			});
			expect(sign).toHaveBeenCalledTimes(2);
			expect(secondSign).toHaveBeenCalledTimes(2);
		});

		it.for(["/oauth2/register", "/oauth2/update-client"] as const)(
			"rechecks a previously available signer at %s",
			async (path) => {
				let available = true;
				const provider = await createProvider({
					...customSigner,
					jwt: {
						sign: async (payload, _header, options) => {
							const alg = options?.signingAlgorithm ?? "RS256";
							if (alg === "ES256" && !available)
								throw new Error("Signer offline");
							return `${encodeJwtPart({ alg })}.${encodeJwtPart(payload)}.sig`;
						},
					},
				});
				const pinned = await provider.createClient({
					id_token_signed_response_alg: "RS256",
				});
				expect(
					(await provider.auth.api.getOpenIdConfig())
						.id_token_signing_alg_values_supported,
				).toContain("ES256");
				available = false;

				const pin = { id_token_signed_response_alg: "ES256" };
				const headers = new Headers(provider.headers);
				headers.set("Content-Type", "application/json");
				const response = await provider.auth.handler(
					new Request(`${authServerBaseUrl}/api/auth${path}`, {
						method: "POST",
						headers,
						body: JSON.stringify(
							path === "/oauth2/register"
								? { redirect_uris: [webRedirectUri], ...pin }
								: { client_id: pinned.client_id, update: pin },
						),
					}),
				);

				expect(response.status).toBe(400);
				expect(await response.json()).toMatchObject({
					error: "invalid_client_metadata",
					error_description: expect.stringContaining('"ES256"'),
				});
				if (path === "/oauth2/update-client") {
					const stored = await provider.auth.api.getOAuthClient({
						headers: provider.headers,
						query: { client_id: pinned.client_id },
					});
					expect(stored?.id_token_signed_response_alg).toBe("RS256");
				}
			},
		);

		it("refuses at registration an algorithm the signer does not honor", async () => {
			const sign = vi.fn(
				async (payload: JWTPayload) =>
					`${encodeJwtPart({ alg: "RS256" })}.${encodeJwtPart(payload)}.sig`,
			);
			const provider = await createProvider({
				...customSigner,
				jwt: { sign },
			});

			expect(
				(await provider.auth.api.getOpenIdConfig())
					.id_token_signing_alg_values_supported,
			).toEqual(["RS256"]);
			await expect(
				provider.createClient({ id_token_signed_response_alg: "ES256" }),
			).rejects.toMatchObject({
				body: {
					error: "invalid_client_metadata",
					error_description: expect.stringContaining('"ES256"'),
				},
			});
			expect(sign).toHaveBeenCalledWith(expect.anything(), undefined, {
				signingKeyId: undefined,
				signingAlgorithm: "ES256",
			});
			await expect(
				provider.createClient({ id_token_signed_response_alg: "RS256" }),
			).resolves.toMatchObject({ id_token_signed_response_alg: "RS256" });
		});

		it("rechecks an unavailable signer after the retry interval", async () => {
			let available = false;
			const sign = vi.fn(
				async (
					payload: JWTPayload,
					_header?: { typ?: string },
					options?: { signingAlgorithm?: string },
				) => {
					const alg = options?.signingAlgorithm ?? "RS256";
					if (alg === "ES256" && !available)
						throw new Error("signer unavailable");
					return `${encodeJwtPart({ alg })}.${encodeJwtPart(payload)}.sig`;
				},
			);
			const provider = await createProvider({ ...customSigner, jwt: { sign } });
			const discover = async () =>
				(await provider.auth.api.getOpenIdConfig())
					.id_token_signing_alg_values_supported;
			expect(await discover()).toEqual(["RS256"]);
			available = true;
			await expect(
				provider.createClient({ id_token_signed_response_alg: "ES256" }),
			).rejects.toMatchObject({ body: { error: "invalid_client_metadata" } });

			const now = vi.spyOn(Date, "now").mockReturnValue(Date.now() + 5_001);
			try {
				expect(await discover()).toEqual(["RS256", "ES256"]);
				await expect(
					provider.createClient({ id_token_signed_response_alg: "ES256" }),
				).resolves.toMatchObject({ id_token_signed_response_alg: "ES256" });
			} finally {
				now.mockRestore();
			}
		});

		it.each([
			[
				"ordinary error",
				Object.assign(new Error("Signer offline"), {
					request: { headers: { authorization: "synthetic-authorization" } },
				}),
			],
			[
				"API error",
				new APIError("SERVICE_UNAVAILABLE", { message: "Signer offline" }),
			],
		])(
			"leaves a code redeemable when a registered signer throws an %s",
			async (_kind, failure) => {
				let offline = false;
				const sign = async (
					payload: JWTPayload,
					_header?: { typ?: string },
					options?: { signingAlgorithm?: string },
				) => {
					const alg = options?.signingAlgorithm ?? "RS256";
					if (offline) throw failure;
					return `${encodeJwtPart({ alg })}.${encodeJwtPart(payload)}.sig`;
				};
				const provider = await createProvider({
					...customSigner,
					jwt: { sign },
				});
				const created = await provider.createClient({
					id_token_signed_response_alg: "ES256",
				});
				const exchange = await provider.authorize(created, [
					"openid",
					"offline_access",
				]);
				const adapter = provider.context.adapter;
				provider.log.mockClear();
				offline = true;
				await expect(exchange()).resolves.toMatchObject({
					error: {
						status: 500,
						error: "server_error",
						error_description: "The provider could not sign the ID token",
					},
				});
				expect(provider.log.mock.calls).toEqual([
					[
						"error",
						"ID token signing failed",
						{ clientId: created.client_id, signingAlgorithm: "ES256" },
					],
				]);
				expect(await adapter.count({ model: "oauthAccessToken" })).toBe(0);
				expect(await adapter.count({ model: "oauthRefreshToken" })).toBe(0);
				offline = false;
				const recovered = await exchange();
				expect(decodeJwt(recovered.data!.id_token).at_hash).toBe(
					leftHalfHash(recovered.data!.access_token, "ES256"),
				);
				expect(await adapter.count({ model: "oauthAccessToken" })).toBe(1);
				expect(await adapter.count({ model: "oauthRefreshToken" })).toBe(1);
				await expect(exchange()).resolves.toMatchObject({
					error: { status: 400, error: "invalid_grant" },
				});
			},
		);

		it.each([
			["with an ID token", ["openid", "offline_access"]],
			["without an ID token", ["profile", "offline_access"]],
		] as const)(
			"sanitizes an access token signer API error %s before issuing tokens",
			async (_label, scopes) => {
				const resource = "https://resource.example.com";
				const privateMessage = "synthetic signing service details";
				const failure = new APIError("SERVICE_UNAVAILABLE", {
					message: privateMessage,
				});
				let offline = false;
				const sign = vi.fn<NonNullable<NonNullable<JwtOptions["jwt"]>["sign"]>>(
					async (payload, header, options) => {
						if (offline && header?.typ === "at+jwt") throw failure;
						return `${encodeJwtPart({ alg: options?.signingAlgorithm ?? "RS256", ...header })}.${encodeJwtPart(payload)}.sig`;
					},
				);
				const provider = await createProvider(
					{ ...customSigner, jwt: { sign } },
					{ resources: [resource], enforcePerClientResources: false },
				);
				const created = await provider.createClient({
					id_token_signed_response_alg: "ES256",
				});
				const exchange = await provider.authorize(
					created,
					[...scopes],
					resource,
				);
				const adapter = provider.context.adapter;
				provider.log.mockClear();
				sign.mockClear();
				offline = true;
				const { error } = await exchange();
				expect(sign).toHaveBeenCalledWith(
					expect.objectContaining({ client_id: created.client_id }),
					{ typ: "at+jwt" },
					expect.anything(),
				);
				expect(error).toMatchObject({
					status: 500,
					error: "server_error",
					error_description: "The provider could not sign the access token",
				});
				expect(JSON.stringify(error)).not.toContain(privateMessage);
				expect(provider.log.mock.calls).toEqual([
					[
						"error",
						"Access token signing failed",
						{ clientId: created.client_id, signingAlgorithm: "RS256" },
					],
				]);
				expect(await adapter.count({ model: "oauthAccessToken" })).toBe(0);
				expect(await adapter.count({ model: "oauthRefreshToken" })).toBe(0);

				offline = false;
				const recovered = await exchange();
				expect(decodeProtectedHeader(recovered.data!.access_token).typ).toBe(
					"at+jwt",
				);
				expect(await adapter.count({ model: "oauthRefreshToken" })).toBe(1);
				await expect(exchange()).resolves.toMatchObject({
					error: { status: 400, error: "invalid_grant" },
				});
			},
		);

		it.each([
			["an empty string", "", undefined],
			["a non-string result", 42, undefined],
			[
				"a token for another algorithm",
				`${encodeJwtPart({ alg: "RS256" })}.e30.sig`,
				"RS256",
			],
			[
				"a token with an unrecognized algorithm",
				`${encodeJwtPart({ alg: "synthetic-authorization" })}.e30.sig`,
				"unrecognized",
			],
		])(
			"rejects %s without consuming the code",
			async (_label, invalid, receivedAlg) => {
				let valid = true;
				const provider = await createProvider({
					...customSigner,
					jwt: {
						sign: async (payload, _header, config) =>
							valid
								? `${encodeJwtPart({ alg: config?.signingAlgorithm ?? "RS256" })}.${encodeJwtPart(payload)}.sig`
								: (invalid as string),
					},
				});
				const client = await provider.createClient({
					id_token_signed_response_alg: "ES256",
				});
				const exchange = await provider.authorize(client, [
					"openid",
					"offline_access",
				]);
				const adapter = provider.context.adapter;
				provider.log.mockClear();
				valid = false;
				const { error } = await exchange();
				if (receivedAlg !== undefined) {
					expect(provider.log.mock.calls).toEqual([
						[
							"error",
							expect.stringContaining(
								"Ensure jwt.sign honors its signingAlgorithm argument",
							),
							{ clientId: client.client_id, expectedAlg: "ES256", receivedAlg },
						],
					]);
				}
				expect(error).toMatchObject({
					status: 500,
					error: "server_error",
					error_description: "The provider could not sign the ID token",
				});
				expect(await adapter.count({ model: "oauthAccessToken" })).toBe(0);
				expect(await adapter.count({ model: "oauthRefreshToken" })).toBe(0);
				valid = true;
				const recovered = await exchange();
				expect(decodeProtectedHeader(recovered.data!.id_token).alg).toBe(
					"ES256",
				);
				await expect(exchange()).resolves.toMatchObject({
					error: { status: 400, error: "invalid_grant" },
				});
			},
		);

		it("caches discovery probes and rechecks explicit pins before signing with the selected algorithm", async () => {
			const sign = vi.fn(
				async (
					payload: JWTPayload,
					header?: { typ?: string },
					signingConfig?: { signingAlgorithm?: string },
				) =>
					`${encodeJwtPart({
						alg: signingConfig?.signingAlgorithm ?? "RS256",
						typ: header?.typ ?? "JWT",
					})}.${encodeJwtPart(payload)}.sig`,
			);
			const provider = await createProvider({
				...customSigner,
				jwt: { sign },
			});

			for (let attempt = 0; attempt < 2; attempt++) {
				expect(
					(await provider.auth.api.getOpenIdConfig())
						.id_token_signing_alg_values_supported,
				).toEqual(["RS256", "ES256"]);
			}
			expect(sign).toHaveBeenCalledTimes(2);
			const first = await provider.createClient({
				id_token_signed_response_alg: "ES256",
			});
			await provider.createClient({ id_token_signed_response_alg: "ES256" });
			expect(sign).toHaveBeenCalledTimes(4);
			const { data } = await provider.issueTokens(first);

			expect(sign).toHaveBeenLastCalledWith(expect.anything(), undefined, {
				signingKeyId: undefined,
				signingAlgorithm: "ES256",
			});
			expect(decodeProtectedHeader(data!.id_token).alg).toBe("ES256");
			expect(decodeJwt(data!.id_token).at_hash).toBe(
				leftHalfHash(data!.access_token, "ES256"),
			);
		});

		it("uses the matching additional EdDSA curve before the primary curve for pinned ID tokens", async () => {
			const provider = await createProvider({
				jwks: {
					remoteUrl: `${authServerBaseUrl}/jwks`,
					keyPairConfig: { alg: "EdDSA", crv: "Ed448" },
					keyPairConfigs: [{ alg: "EdDSA", crv: "Ed25519" }],
				},
				jwt: {
					sign: (payload) =>
						`${encodeJwtPart({ alg: "EdDSA" })}.${encodeJwtPart(payload)}.sig`,
				},
			});
			const pinned = await provider.createClient({
				id_token_signed_response_alg: "EdDSA",
			});
			const unpinned = await provider.createClient();
			const { data: pinnedTokens } = await provider.issueTokens(pinned);
			const { data: unpinnedTokens } = await provider.issueTokens(unpinned);

			expect(decodeJwt(pinnedTokens!.id_token).at_hash).toBe(
				leftHalfHash(pinnedTokens!.access_token, "EdDSA"),
			);
			expect(decodeJwt(unpinnedTokens!.id_token).at_hash).toBe(
				leftHalfHash(unpinnedTokens!.access_token, "Ed448"),
			);
		});

		it("rejects a custom EdDSA pin without a curve on the matching entry", async () => {
			const provider = await createProvider({
				jwks: {
					remoteUrl: `${authServerBaseUrl}/jwks`,
					keyPairConfig: { alg: "EdDSA", crv: "Ed448" },
					keyPairConfigs: [{ alg: "EdDSA" }],
				},
				jwt: {
					sign: (payload) =>
						`${encodeJwtPart({ alg: "EdDSA" })}.${encodeJwtPart(payload)}.sig`,
				},
			});

			await expect(
				provider.createClient({ id_token_signed_response_alg: "EdDSA" }),
			).rejects.toMatchObject({
				body: {
					error: "invalid_client_metadata",
					error_description: expect.stringContaining('"EdDSA"'),
				},
			});
		});
	});
});

/**
 * @see https://openid.net/specs/openid-connect-backchannel-1_0.html#LogoutToken
 */
describe("back-channel logout tokens follow id_token_signed_response_alg", () => {
	afterEach(() => {
		vi.unstubAllGlobals();
		vi.restoreAllMocks();
	});

	it("discards a logout token signer API error after deleting the session", async () => {
		const failure = new APIError("SERVICE_UNAVAILABLE", {
			message: "synthetic signing service details",
		});
		const sign = vi.fn<NonNullable<NonNullable<JwtOptions["jwt"]>["sign"]>>(
			async (payload, header, options) => {
				if (header?.typ === "logout+jwt") throw failure;
				return `${encodeJwtPart({ alg: options?.signingAlgorithm ?? "RS256" })}.${encodeJwtPart(payload)}.sig`;
			},
		);
		const provider = await createProvider({
			jwks: {
				remoteUrl: `${authServerBaseUrl}/jwks`,
				keyPairConfig: { alg: "RS256" },
				keyPairConfigs: [{ alg: "ES256" }],
			},
			jwt: { sign },
		});
		const created = await provider.createClient({
			id_token_signed_response_alg: "ES256",
			backchannel_logout_uri: "https://rp.example.com/logout",
		});
		await expect(provider.issueTokens(created)).resolves.toMatchObject({
			data: { access_token: expect.any(String) },
		});
		const session = await provider.auth.api.getSession({
			headers: provider.headers,
		});
		const fetch = vi.spyOn(globalThis, "fetch");
		provider.log.mockClear();

		await provider.auth.api.signOut({ headers: provider.headers });

		expect(sign).toHaveBeenCalledWith(
			expect.objectContaining({ sid: session!.session.id }),
			{ typ: "logout+jwt" },
			expect.objectContaining({ signingAlgorithm: "ES256" }),
		);
		expect(provider.log.mock.calls).toEqual([
			[
				"warn",
				"back-channel logout delivery failed",
				{ clientId: created.client_id, signingAlgorithm: "ES256" },
			],
		]);
		expect(fetch).not.toHaveBeenCalled();
		expect(
			await provider.context.adapter.findOne({
				model: "session",
				where: [{ field: "id", value: session!.session.id }],
			}),
		).toBeNull();
	});

	it("signs each client's logout token with its algorithm and resolves each key once", async () => {
		const provider = await createProvider({
			jwks: {
				keyPairConfig: { alg: "RS256" },
				keyPairConfigs: [
					{ alg: "EdDSA" },
					...(mlDsaConfig ? [mlDsaConfig] : []),
				],
			},
		});
		const clients = [
			{ name: "default", alg: "RS256", registered: undefined },
			{ name: "eddsa-a", alg: "EdDSA", registered: "EdDSA" },
			{ name: "eddsa-b", alg: "EdDSA", registered: "EdDSA" },
			...(mlDsaConfig
				? [{ name: "ml-dsa", alg: "ML-DSA-65", registered: "ML-DSA-65" }]
				: []),
			{ name: "stale", alg: "PS384", registered: undefined },
		];
		const received = new Map<string, string>();
		const networkFetch = globalThis.fetch.bind(globalThis);
		vi.stubGlobal(
			"fetch",
			async (input: RequestInfo | URL, init?: RequestInit) => {
				const url = String(input instanceof Request ? input.url : input);
				const match = /^https:\/\/rp\.example\.com\/logout\/([a-z0-9-]+)$/.exec(
					url,
				);
				if (!match) return networkFetch(input, init);
				const body = new URLSearchParams(String(init?.body));
				received.set(match[1]!, body.get("logout_token")!);
				return new Response(null, { status: 200 });
			},
		);
		for (const entry of clients) {
			const created = await provider.createClient({
				id_token_signed_response_alg: entry.registered,
				backchannel_logout_uri: `https://rp.example.com/logout/${entry.name}`,
			});
			await provider.issueTokens(created);
			if (entry.name === "stale") {
				await provider.context.adapter.update({
					model: "oauthClient",
					where: [{ field: "clientId", value: created.client_id }],
					update: { metadata: toStoredClientMetadata(undefined, "PS384") },
				});
			}
		}
		const findMany = vi.spyOn(provider.context.adapter, "findMany");
		const warn = vi.spyOn(provider.context.logger, "warn");

		await provider.auth.api.signOut({ headers: provider.headers });
		const keyReads = findMany.mock.calls.filter(
			([query]) => query.model === "jwks",
		).length;

		const { keys } = await provider.auth.api.getJwks();
		for (const entry of clients.filter((c) => c.name !== "stale")) {
			const { protectedHeader, payload } = await jwtVerify(
				received.get(entry.name)!,
				createLocalJWKSet({ keys }),
				{ algorithms: [entry.alg] },
			);
			expect(protectedHeader).toMatchObject({
				alg: entry.alg,
				typ: "logout+jwt",
			});
			expect(payload.events).toBeDefined();
		}
		expect(received.has("stale")).toBe(false);
		expect(
			warn.mock.calls.some(([message]) =>
				String(message).includes("unable to prepare a logout token"),
			),
		).toBe(true);
		const distinctAlgorithms = new Set(
			clients.filter((c) => c.name !== "stale").map((c) => c.alg),
		);
		expect(keyReads).toBe(distinctAlgorithms.size);
	});
});
