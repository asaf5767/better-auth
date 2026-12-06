import type { SchemaClient } from "./types";
import { parseClientMetadata } from "./utils";

/**
 * Complete internal OAuth client record vocabulary.
 *
 * `satisfies Record<keyof SchemaClient, true>` makes additions to SchemaClient
 * fail type checking until this boundary is deliberately updated.
 */
const OAUTH_CLIENT_RECORD_FIELDS = {
	clientId: true,
	clientSecret: true,
	clientDiscoveryId: true,
	disabled: true,
	scopes: true,
	clientCredentialsScopes: true,
	userId: true,
	createdAt: true,
	updatedAt: true,
	expiresAt: true,
	name: true,
	uri: true,
	icon: true,
	contacts: true,
	tos: true,
	policy: true,
	softwareId: true,
	softwareVersion: true,
	softwareStatement: true,
	redirectUris: true,
	postLogoutRedirectUris: true,
	backchannelLogoutUri: true,
	backchannelLogoutSessionRequired: true,
	frontchannelLogoutUri: true,
	frontchannelLogoutSessionRequired: true,
	tokenEndpointAuthMethod: true,
	grantTypes: true,
	responseTypes: true,
	applicationType: true,
	jwks: true,
	jwksUri: true,
	requirePKCE: true,
	dpopBoundAccessTokens: true,
	requirePushedAuthorizationRequests: true,
	skipConsent: true,
	enableEndSession: true,
	subjectType: true,
	sectorIdentifier: true,
	referenceId: true,
	metadata: true,
	metadataRevision: true,
} as const satisfies Record<keyof SchemaClient, true>;

const OAUTH_CLIENT_RECORD_FIELD_NAMES = Object.freeze(
	Object.keys(OAUTH_CLIENT_RECORD_FIELDS) as (keyof SchemaClient)[],
);

/**
 * Canonical wire fields emitted by schemaToOAuth. They are mapped explicitly
 * and therefore must never also survive inside the opaque metadata envelope.
 */
const OAUTH_CLIENT_WIRE_FIELD_NAMES = [
	"client_id",
	"client_secret",
	"client_secret_expires_at",
	"scope",
	"user_id",
	"client_id_issued_at",
	"client_name",
	"client_uri",
	"logo_uri",
	"contacts",
	"tos_uri",
	"policy_uri",
	"jwks",
	"jwks_uri",
	"software_id",
	"software_version",
	"software_statement",
	"redirect_uris",
	"post_logout_redirect_uris",
	"backchannel_logout_uri",
	"backchannel_logout_session_required",
	"frontchannel_logout_uri",
	"frontchannel_logout_session_required",
	"token_endpoint_auth_method",
	"grant_types",
	"response_types",
	"application_type",
	"id_token_signed_response_alg",
	"disabled",
	"skip_consent",
	"enable_end_session",
	"require_pkce",
	"dpop_bound_access_tokens",
	"require_pushed_authorization_requests",
	"subject_type",
	"reference_id",
] as const;

const OPAQUE_METADATA_RESERVED_FIELDS = new Set<string>([
	...OAUTH_CLIENT_RECORD_FIELD_NAMES,
	...OAUTH_CLIENT_WIRE_FIELD_NAMES,
	"public",
	"type",
	"resources",
	"client_credentials_scopes",
]);

const CIMD_FORBIDDEN_SERVER_FIELD_NAMES = new Set([
	"disabled",
	"client_secret",
	"client_secret_expires_at",
	"client_id_issued_at",
	"skip_consent",
	"enable_end_session",
	"require_pkce",
	"reference_id",
	"user_id",
	"resources",
	"clientSecret",
	"clientDiscoveryId",
	"sectorIdentifier",
	"skipConsent",
	"enableEndSession",
	"requirePKCE",
	"referenceId",
	"userId",
	"clientId",
	"applicationType",
	"tokenEndpointAuthMethod",
	"redirectUris",
	"postLogoutRedirectUris",
	"grantTypes",
	"responseTypes",
	"scopes",
	"expiresAt",
	"createdAt",
	"updatedAt",
	"metadataRevision",
	"softwareId",
	"softwareVersion",
	"softwareStatement",
	"backchannelLogoutUri",
	"backchannelLogoutSessionRequired",
	"jwksUri",
	"dpopBoundAccessTokens",
	"requirePushedAuthorizationRequests",
	"subjectType",
]);

export function isForbiddenCimdClientMetadataField(field: string): boolean {
	return CIMD_FORBIDDEN_SERVER_FIELD_NAMES.has(field);
}

export function isReservedOAuthClientMetadataField(field: string): boolean {
	return OPAQUE_METADATA_RESERVED_FIELDS.has(field);
}

export function stripReservedOAuthClientMetadataExtensions(
	metadata: Record<string, unknown> | undefined,
): Record<string, unknown> | undefined {
	if (!metadata) return undefined;
	return Object.fromEntries(
		Object.entries(metadata).filter(
			([field]) => !OPAQUE_METADATA_RESERVED_FIELDS.has(field),
		),
	);
}

type StoredProtocolMetadata = {
	id_token_signed_response_alg?: string;
	documentValidatedAt?: number;
};

function readProtocolMetadata(
	client: Pick<SchemaClient, "metadata">,
): StoredProtocolMetadata {
	// Older provider versions already reserved the nested `metadata` key.
	const internal = parseClientMetadata(client.metadata)?.metadata;
	return typeof internal === "object" && internal !== null
		? (internal as StoredProtocolMetadata)
		: {};
}

export function getClientIdTokenSigningAlg(
	client: Pick<SchemaClient, "metadata">,
): string | undefined {
	const value = readProtocolMetadata(client).id_token_signed_response_alg;
	return typeof value === "string" && value.length > 0 ? value : undefined;
}

export function getClientMetadataDocumentValidatedAt(
	client: Pick<SchemaClient, "metadata" | "updatedAt">,
): number | undefined {
	const value = readProtocolMetadata(client).documentValidatedAt;
	return typeof value === "number" && Number.isFinite(value)
		? value
		: client.updatedAt == null
			? undefined
			: new Date(client.updatedAt).getTime();
}

export function toStoredClientMetadata(
	metadata: Record<string, unknown> | undefined,
	alg: string | undefined,
	documentValidatedAt?: number,
): Record<string, unknown> | undefined {
	const { metadata: _reserved, ...extensions } = metadata ?? {};
	if (alg !== undefined || documentValidatedAt !== undefined) {
		const internal: StoredProtocolMetadata = {
			...(alg === undefined ? {} : { id_token_signed_response_alg: alg }),
			...(documentValidatedAt === undefined ? {} : { documentValidatedAt }),
		};
		return { ...extensions, metadata: internal };
	}
	return Object.keys(extensions).length > 0 ? extensions : undefined;
}
