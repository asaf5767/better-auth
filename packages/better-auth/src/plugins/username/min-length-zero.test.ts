import { describe, expect, it } from "vitest";
import { getTestInstance } from "../../test-utils/test-instance";
import { username } from ".";
import { usernameClient } from "./client";

describe("username length limits of 0", () => {
	it("allows a one-character username when minUsernameLength is 0", async () => {
		const { client } = await getTestInstance(
			{
				plugins: [username({ minUsernameLength: 0 })],
			},
			{
				clientOptions: {
					plugins: [usernameClient()],
				},
				disableTestUser: true,
			},
		);

		const signedUp = await client.signUp.email({
			email: "short-username@test.com",
			password: "password123",
			name: "Short",
			username: "a",
		});
		expect(signedUp.error).toBeNull();
		expect(signedUp.data?.user).toMatchObject({ username: "a" });
	});

	it("rejects a username when maxUsernameLength is 0", async () => {
		const { client } = await getTestInstance(
			{
				plugins: [username({ maxUsernameLength: 0 })],
			},
			{
				clientOptions: {
					plugins: [usernameClient()],
				},
				disableTestUser: true,
			},
		);

		const signedUp = await client.signUp.email({
			email: "max-zero@test.com",
			password: "password123",
			name: "Max",
			username: "abc",
		});
		expect(signedUp.error?.code).toBe("USERNAME_TOO_LONG");
	});
});
