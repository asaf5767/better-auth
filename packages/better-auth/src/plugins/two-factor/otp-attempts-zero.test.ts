import { createOTP } from "@better-auth/utils/otp";
import { describe, expect, it } from "vitest";
import { parseSetCookieHeader } from "../../cookies";
import { symmetricDecrypt } from "../../crypto";
import { getTestInstance } from "../../test-utils/test-instance";
import { DEFAULT_SECRET } from "../../utils/constants";
import { twoFactor, twoFactorClient } from ".";
import type { TwoFactorTable } from "./types";

describe("two-factor OTP allowedAttempts of 0", () => {
	it("rejects the first OTP submission when no attempts are allowed", async () => {
		let otp = "";
		const { auth, client, testUser, cookieSetter } = await getTestInstance(
			{
				secret: DEFAULT_SECRET,
				plugins: [
					twoFactor({
						otpOptions: {
							allowedAttempts: 0,
							async sendOTP({ otp: issued }) {
								otp = issued;
							},
						},
					}),
				],
			},
			{
				clientOptions: {
					plugins: [twoFactorClient()],
				},
			},
		);

		const headers = new Headers();
		await client.signIn.email(
			{
				email: testUser.email,
				password: testUser.password,
			},
			{ onSuccess: cookieSetter(headers) },
		);
		await client.twoFactor.enable({
			password: testUser.password,
			fetchOptions: { headers, onSuccess: cookieSetter(headers) },
		});
		const session = await auth.api.getSession({ headers });
		const record = await (await auth.$context).adapter.findOne<TwoFactorTable>({
			model: "twoFactor",
			where: [{ field: "userId", value: session!.user.id }],
		});
		const secret = await symmetricDecrypt({
			key: DEFAULT_SECRET,
			data: record!.secret,
		});
		const code = await createOTP(secret).totp();
		await client.twoFactor.verifyTotp({
			code,
			fetchOptions: { headers, onSuccess: cookieSetter(headers) },
		});

		const challenge = new Headers();
		await client.signIn.email(
			{
				email: testUser.email,
				password: testUser.password,
			},
			{
				onResponse(context) {
					const parsed = parseSetCookieHeader(
						context.response.headers.get("Set-Cookie") || "",
					);
					challenge.append(
						"cookie",
						`better-auth.two_factor=${parsed.get("better-auth.two_factor")?.value}`,
					);
				},
			},
		);
		await client.twoFactor.sendOtp({
			fetchOptions: { headers: challenge },
		});
		expect(otp).toHaveLength(6);

		const verified = await client.twoFactor.verifyOtp({
			code: otp,
			fetchOptions: { headers: challenge },
		});
		expect(verified.error?.code).toBe("TOO_MANY_ATTEMPTS_REQUEST_NEW_CODE");
		expect(verified.data?.token ?? null).toBeNull();
	});
});
