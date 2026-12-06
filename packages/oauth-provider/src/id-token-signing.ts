import type { GenericEndpointContext } from "@better-auth/core";
import { APIError } from "better-auth/api";
import type {
	JWSAlgorithms,
	JwtOptions,
	ResolvedSigningKey,
} from "better-auth/plugins";
import {
	generateExportedKeyPair,
	resolveSigningKey,
	signJWT,
} from "better-auth/plugins";
import { CompactSign, decodeProtectedHeader, importJWK } from "jose";
import { getClientIdTokenSigningAlg } from "./client-metadata";
import { resolveTokenHashDigest } from "./token-hash";
import type { OAuthOptions, SchemaClient, Scope } from "./types";
import { decryptStoredClientSecret, getJwtPlugin } from "./utils";

function configuredAlgorithms(
	options: JwtOptions | undefined,
): JWSAlgorithms[] {
	return [
		...new Set([
			options?.jwks?.keyPairConfig?.alg ?? "EdDSA",
			...(options?.jwks?.keyPairConfigs?.map(({ alg }) => alg) ?? []),
		]),
	].filter((alg: string) => alg !== "none");
}

type SigningCapability = {
	available?: boolean;
	expiresAt: number;
	pending?: Promise<boolean> | undefined;
};

const knownCapabilities = new WeakMap<
	GenericEndpointContext["context"]["adapter"],
	Map<JWSAlgorithms, SigningCapability>
>();
const SIGNING_CAPABILITY_TTL = 60_000;
const SIGNING_CAPABILITY_RETRY = 5_000;

async function canSignWithKey(
	key: ResolvedSigningKey | null,
	alg: JWSAlgorithms,
): Promise<boolean> {
	if (!key || key.alg !== alg) return false;
	await new CompactSign(new Uint8Array())
		.setProtectedHeader({ alg })
		.sign(key.privateKey);
	return true;
}

export function idTokenKeyOverrides(
	options: JwtOptions | undefined,
	algorithm: JWSAlgorithms,
) {
	return {
		signingAlgorithm: algorithm,
		allowKeyCreation: canCreatePrimarySigningKey(options, algorithm),
	};
}

function canCreatePrimarySigningKey(
	options: JwtOptions | undefined,
	alg: JWSAlgorithms,
) {
	return (
		!options?.adapter?.getJwks &&
		!options?.adapter?.createJwk &&
		alg === (options?.jwks?.keyPairConfig?.alg ?? "EdDSA")
	);
}

function requiresStoredSigningKey(
	options: JwtOptions | undefined,
	alg: JWSAlgorithms,
) {
	return !options?.jwt?.sign && !canCreatePrimarySigningKey(options, alg);
}

async function probeSigningAlgorithm(
	ctx: GenericEndpointContext,
	options: JwtOptions | undefined,
	alg: JWSAlgorithms,
): Promise<boolean> {
	try {
		if (options?.jwt?.sign) {
			if (alg === "EdDSA") {
				const config = getKeyPairConfig(options, alg);
				const curve = config?.alg === "EdDSA" ? config.crv : undefined;
				if (!resolveTokenHashDigest({ alg, curve })) return false;
			}
			const now = Math.floor(Date.now() / 1000);
			const token = await signJWT(ctx, {
				options,
				payload: { iat: now, exp: now },
				signingAlgorithm: alg,
			});
			return decodeProtectedHeader(token).alg === alg;
		}

		const key = await resolveSigningKey(ctx, options, {
			signingAlgorithm: alg,
			allowKeyCreation: false,
		});
		if (key) return await canSignWithKey(key, alg);

		// Only the primary algorithm in the built-in keyring can be offered
		// before provisioning. Check core's generation config without writing.
		if (requiresStoredSigningKey(options, alg)) {
			return false;
		}
		const additionalConfig = options?.jwks?.keyPairConfigs?.find(
			(config) => config.alg === alg,
		);
		const { privateWebKey } = await generateExportedKeyPair(
			additionalConfig
				? { jwks: { keyPairConfig: additionalConfig } }
				: options,
		);
		const privateKey = await importJWK(privateWebKey, alg);
		return await canSignWithKey({ alg, kid: "", privateKey }, alg);
	} catch {
		return false;
	}
}

function checkSigningCapability(
	ctx: GenericEndpointContext,
	options: JwtOptions | undefined,
	alg: JWSAlgorithms,
	{ recheckAvailable = false }: { recheckAvailable?: boolean } = {},
): Promise<boolean> {
	const adapter = ctx.context.adapter;
	let capabilities = knownCapabilities.get(adapter);
	if (!capabilities) {
		capabilities = new Map();
		knownCapabilities.set(adapter, capabilities);
	}
	const previous = capabilities.get(alg);
	if (previous?.pending) return previous.pending;
	if (
		previous &&
		previous.expiresAt > Date.now() &&
		(!recheckAvailable || previous.available === false) &&
		!requiresStoredSigningKey(options, alg)
	) {
		return Promise.resolve(previous.available === true);
	}
	const capability: SigningCapability = {
		available: previous?.available,
		expiresAt: 0,
	};
	const pending = probeSigningAlgorithm(ctx, options, alg).then((available) => {
		capability.available = available;
		capability.expiresAt =
			Date.now() +
			(available ? SIGNING_CAPABILITY_TTL : SIGNING_CAPABILITY_RETRY);
		capability.pending = undefined;
		return available;
	});
	capability.pending = pending;
	capabilities.set(alg, capability);
	return pending;
}

export async function refreshIdTokenSigningAlgorithms(
	ctx: GenericEndpointContext,
	opts: OAuthOptions<Scope[]>,
): Promise<void> {
	if (opts.disableJwtPlugin) return;
	const options = getJwtPlugin(ctx.context).options;
	await Promise.all(
		configuredAlgorithms(options).map((alg) =>
			checkSigningCapability(ctx, options, alg),
		),
	);
}

export function getIdTokenSigningAlgorithms(
	ctx: GenericEndpointContext,
	opts: OAuthOptions<Scope[]>,
	options: JwtOptions | undefined,
): JWSAlgorithms[] | ["HS256"] {
	if (opts.disableJwtPlugin) return ["HS256"];
	const primary = options?.jwks?.keyPairConfig?.alg ?? "EdDSA";
	const capabilities = knownCapabilities.get(ctx.context.adapter);
	return configuredAlgorithms(options).filter(
		(alg) => capabilities?.get(alg)?.available ?? alg === primary,
	);
}

export function getKeyPairConfig(options: JwtOptions | undefined, alg: string) {
	// Explicit overrides use keyPairConfigs first, as resolveSigningKey does.
	return (
		options?.jwks?.keyPairConfigs?.find((config) => config.alg === alg) ??
		(options?.jwks?.keyPairConfig?.alg === alg
			? options.jwks.keyPairConfig
			: undefined)
	);
}

export function resolveClientIdTokenSigningAlg(
	ctx: GenericEndpointContext,
	options: JwtOptions | undefined,
	client: Pick<SchemaClient<Scope[]>, "metadata">,
): JWSAlgorithms | undefined {
	const registered = getClientIdTokenSigningAlg(client);
	if (registered === undefined) return undefined;
	const alg = configuredAlgorithms(options).find((alg) => alg === registered);
	if (!alg) throw unavailableSigningAlgorithm(ctx, registered);
	return alg;
}

function unavailableSigningAlgorithm(ctx: GenericEndpointContext, alg: string) {
	ctx.context.logger.error(
		"Registered ID token signing algorithm is unavailable",
		{
			signingAlgorithm: alg,
		},
	);
	return idTokenSigningFailed();
}

export function idTokenSigningFailed() {
	return new APIError("INTERNAL_SERVER_ERROR", {
		error: "server_error",
		error_description: "The provider could not sign the ID token",
	});
}

export type PinnedIdTokenSigner =
	| { algorithm: "HS256"; secret: string }
	| { algorithm: JWSAlgorithms; key?: ResolvedSigningKey };

export async function preparePinnedIdTokenSigner(
	ctx: GenericEndpointContext,
	opts: OAuthOptions<Scope[]>,
	client: Pick<SchemaClient<Scope[]>, "clientId" | "metadata" | "clientSecret">,
): Promise<PinnedIdTokenSigner | undefined> {
	const registered = getClientIdTokenSigningAlg(client);
	if (registered === undefined) return undefined;

	if (opts.disableJwtPlugin) {
		if (registered !== "HS256" || !client.clientSecret) {
			throw unavailableSigningAlgorithm(ctx, registered);
		}
		try {
			const secret = await decryptStoredClientSecret(
				ctx,
				opts.storeClientSecret,
				client.clientSecret,
			);
			if (secret) return { algorithm: "HS256", secret };
		} catch {
			// Decryption callbacks can throw errors containing secret material.
		}
		ctx.context.logger.error("ID token signing key resolution failed", {
			clientId: client.clientId,
			signingAlgorithm: "HS256",
		});
		throw idTokenSigningFailed();
	}

	const options = getJwtPlugin(ctx.context).options;
	const algorithm = resolveClientIdTokenSigningAlg(ctx, options, client)!;
	if (options?.jwt?.sign) return { algorithm };
	try {
		const key = await resolveSigningKey(
			ctx,
			options,
			idTokenKeyOverrides(options, algorithm),
		);
		if (key && (await canSignWithKey(key, algorithm)))
			return { algorithm, key };
	} catch {
		throw unavailableSigningAlgorithm(ctx, algorithm);
	}
	throw unavailableSigningAlgorithm(ctx, algorithm);
}

export async function assertIdTokenSigningAlgSupported(
	ctx: GenericEndpointContext | undefined,
	opts: OAuthOptions<Scope[]>,
	alg: string,
	hasClientSecret: boolean,
): Promise<void> {
	if (opts.disableJwtPlugin) {
		if (alg === "HS256" && hasClientSecret) return;
	} else if (ctx) {
		const options = getJwtPlugin(ctx.context).options;
		const configured = configuredAlgorithms(options).find(
			(value) => value === alg,
		);
		if (
			configured &&
			(await checkSigningCapability(ctx, options, configured, {
				recheckAvailable: true,
			}))
		)
			return;
	}
	throw new APIError("BAD_REQUEST", {
		error: "invalid_client_metadata",
		error_description: `id_token_signed_response_alg "${alg}" is unsupported for this client`,
	});
}
