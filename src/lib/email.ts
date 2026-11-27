import type { Env } from "../env.js";

export type EmailMessage = {
	to: string;
	subject: string;
	html: string;
	text?: string;
};

/**
 * Sends one transactional email through Resend. Never throws: callers get
 * `false` when email is not configured, the request fails, or Resend returns a
 * non-2xx status. Recipient addresses are never logged here.
 */
export const sendEmail = async (
	env: Pick<Env, "RESEND_API_KEY" | "RESEND_FROM_EMAIL">,
	message: EmailMessage,
): Promise<boolean> => {
	if (!env.RESEND_API_KEY) return false;
	const payload: Record<string, unknown> = {
		from: env.RESEND_FROM_EMAIL,
		to: [message.to],
		subject: message.subject,
		html: message.html,
	};
	if (message.text) payload.text = message.text;
	try {
		const response = await fetch("https://api.resend.com/emails", {
			method: "POST",
			headers: {
				Authorization: `Bearer ${env.RESEND_API_KEY}`,
				"Content-Type": "application/json",
			},
			body: JSON.stringify(payload),
		});
		return response.ok;
	} catch {
		return false;
	}
};
