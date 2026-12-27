import { afterEach, describe, expect, it, vi } from "vitest";
import { getTestInstance } from "../../test-utils/test-instance";
import { magicLink } from ".";
import { magicLinkClient } from "./client";

afterEach(() => {
	vi.useRealTimers();
});

describe("magic link expiresIn of 0", () => {
	it("expires the link immediately instead of using the five-minute default", async () => {
		let token = "";
		const { client, testUser } = await getTestInstance(
			{
				plugins: [
					magicLink({
						expiresIn: 0,
						async sendMagicLink(data) {
							token = data.token;
						},
					}),
				],
			},
			{
				clientOptions: {
					plugins: [magicLinkClient()],
				},
			},
		);

		await client.signIn.magicLink({ email: testUser.email });
		expect(token).toBeTruthy();

		vi.useFakeTimers();
		await vi.advanceTimersByTimeAsync(1000);
		const verified = await client.magicLink.verify({
			query: { token },
		});
		expect(verified.error).not.toBeNull();
		expect(verified.data?.session ?? null).toBeNull();
	});
});
