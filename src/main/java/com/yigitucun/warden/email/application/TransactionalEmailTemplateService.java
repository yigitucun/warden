package com.yigitucun.warden.email.application;

import com.yigitucun.warden.web.WardenLocalizer;
import org.springframework.stereotype.Service;
import org.springframework.web.util.HtmlUtils;

@Service
public class TransactionalEmailTemplateService {

	private static final String FONT_STACK =
			"-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,Helvetica,Arial,sans-serif";
	private static final String MONO_STACK =
			"ui-monospace,SFMono-Regular,Menlo,Monaco,Consolas,'Liberation Mono',monospace";

	private final WardenLocalizer localizer;

	public TransactionalEmailTemplateService(WardenLocalizer localizer) {
		this.localizer = localizer;
	}

	public RenderedEmail renderTestEmail(String realmName, String realmDisplayName) {
		String badgeLabel = nonBlankOr(realmDisplayName, realmName);
		String subject = this.localizer.text("admin.email.test.subject", realmName);
		String heading = this.localizer.text("email.template.test.heading");
		String body = this.localizer.text("email.template.test.body", badgeLabel);
		String footerNote = this.localizer.text("email.template.test.footer");
		return render(subject, badgeLabel, null, heading, body, null, null, null, footerNote);
	}

	public RenderedEmail renderEmailVerification(String realmDisplayName, String username, String verifyUrl) {
		String subject = this.localizer.text("selfService.email.verify.subject", realmDisplayName);
		String heading = this.localizer.text("email.template.verify.heading");
		String body = this.localizer.text("email.template.verify.body", realmDisplayName);
		String actionLabel = this.localizer.text("email.template.verify.action");
		String expirationNote = this.localizer.text("email.template.verify.expires");
		String ignoreNote = this.localizer.text("email.template.ignoreNotice");
		return render(subject, realmDisplayName, username, heading, body, actionLabel, verifyUrl, expirationNote, ignoreNote);
	}

	public RenderedEmail renderPasswordReset(String realmDisplayName, String username, String resetUrl) {
		String subject = this.localizer.text("selfService.email.reset.subject", realmDisplayName);
		String heading = this.localizer.text("email.template.reset.heading");
		String body = this.localizer.text("email.template.reset.body", realmDisplayName);
		String actionLabel = this.localizer.text("email.template.reset.action");
		String expirationNote = this.localizer.text("email.template.reset.expires");
		String ignoreNote = this.localizer.text("email.template.ignoreNotice");
		return render(subject, realmDisplayName, username, heading, body, actionLabel, resetUrl, expirationNote, ignoreNote);
	}

	private RenderedEmail render(
			String subject,
			String realmLabel,
			String username,
			String heading,
			String body,
			String actionLabel,
			String actionUrl,
			String expirationNote,
			String footerNote
	) {
		String greeting = (username != null && !username.isBlank())
				? this.localizer.text("email.template.greeting", username.trim())
				: null;
		String copyLinkLabel = this.localizer.text("email.template.copyLink");

		String plainText = buildPlainText(
				realmLabel, greeting, heading, body, actionLabel, actionUrl, copyLinkLabel, expirationNote, footerNote
		);
		String html = buildHtml(
				subject, realmLabel, greeting, heading, body, actionLabel, actionUrl, copyLinkLabel, expirationNote, footerNote
		);
		return new RenderedEmail(subject, plainText, html);
	}

	private static String buildPlainText(
			String realmLabel,
			String greeting,
			String heading,
			String body,
			String actionLabel,
			String actionUrl,
			String copyLinkLabel,
			String expirationNote,
			String footerNote
	) {
		StringBuilder sb = new StringBuilder();
		sb.append("Warden");
		if (realmLabel != null && !realmLabel.isBlank()) {
			sb.append(" — ").append(realmLabel);
		}
		sb.append("\n\n");
		sb.append(heading).append("\n\n");
		if (greeting != null) {
			sb.append(greeting).append("\n\n");
		}
		sb.append(body).append("\n");
		if (actionUrl != null && !actionUrl.isBlank()) {
			sb.append("\n");
			if (actionLabel != null && !actionLabel.isBlank()) {
				sb.append(actionLabel).append(":\n");
			}
			else {
				sb.append(copyLinkLabel).append("\n");
			}
			sb.append(actionUrl).append("\n");
		}
		if (expirationNote != null && !expirationNote.isBlank()) {
			sb.append("\n").append(expirationNote);
		}
		if (footerNote != null && !footerNote.isBlank()) {
			sb.append("\n").append(footerNote);
		}
		return sb.toString().trim();
	}

	private static String buildHtml(
			String subject,
			String realmLabel,
			String greeting,
			String heading,
			String body,
			String actionLabel,
			String actionUrl,
			String copyLinkLabel,
			String expirationNote,
			String footerNote
	) {
		String escapedSubject = escape(subject);
		String escapedRealm = escape(realmLabel);
		String escapedGreeting = greeting != null ? escape(greeting) : null;
		String escapedHeading = escape(heading);
		String escapedBody = escape(body);
		String escapedActionLabel = actionLabel != null ? escape(actionLabel) : null;
		String escapedActionUrl = actionUrl != null ? escape(actionUrl) : null;
		String escapedCopyLabel = escape(copyLinkLabel);
		String escapedExpiration = expirationNote != null ? escape(expirationNote) : null;
		String escapedFooter = footerNote != null ? escape(footerNote) : null;

		StringBuilder html = new StringBuilder(2048);
		html.append("<!DOCTYPE html>");
		html.append("<html lang=\"en\"><head>");
		html.append("<meta charset=\"UTF-8\">");
		html.append("<meta name=\"viewport\" content=\"width=device-width,initial-scale=1.0\">");
		html.append("<title>").append(escapedSubject).append("</title>");
		html.append("</head>");
		html.append("<body style=\"margin:0;padding:0;background-color:#f4f4f5;font-family:").append(FONT_STACK)
				.append(";color:#18181b;-webkit-font-smoothing:antialiased;\">");

		// Outer container table
		html.append("<table role=\"presentation\" width=\"100%\" cellpadding=\"0\" cellspacing=\"0\" border=\"0\" ")
				.append("style=\"background-color:#f4f4f5;width:100%;margin:0;padding:40px 16px;\">");
		html.append("<tr><td align=\"center\">");

		// Centered 520px white card
		html.append("<table role=\"presentation\" width=\"100%\" cellpadding=\"0\" cellspacing=\"0\" border=\"0\" ")
				.append("style=\"max-width:520px;width:100%;background-color:#ffffff;border:1px solid #e4e4e7;border-radius:12px;border-collapse:separate;\">");

		// Header: Warden brand + subtle realm pill
		html.append("<tr><td style=\"padding:24px 32px 20px 32px;border-bottom:1px solid #f4f4f5;\">");
		html.append("<table role=\"presentation\" width=\"100%\" cellpadding=\"0\" cellspacing=\"0\" border=\"0\"><tr>");
		html.append("<td style=\"font-size:15px;font-weight:700;letter-spacing:-0.01em;color:#18181b;font-family:")
				.append(FONT_STACK).append(";\">Warden</td>");
		if (!escapedRealm.isEmpty()) {
			html.append("<td align=\"right\">");
			html.append("<span style=\"display:inline-block;padding:3px 10px;font-size:12px;font-weight:500;")
					.append("color:#52525b;background-color:#f4f4f5;border:1px solid #e4e4e7;border-radius:9999px;font-family:")
					.append(FONT_STACK).append(";\">")
					.append(escapedRealm)
					.append("</span>");
			html.append("</td>");
		}
		html.append("</tr></table>");
		html.append("</td></tr>");

		// Main body
		html.append("<tr><td style=\"padding:28px 32px;\">");
		html.append("<h1 style=\"margin:0 0 12px 0;font-size:20px;line-height:1.35;font-weight:600;letter-spacing:-0.02em;color:#18181b;font-family:")
				.append(FONT_STACK).append(";\">")
				.append(escapedHeading)
				.append("</h1>");

		if (escapedGreeting != null && !escapedGreeting.isEmpty()) {
			html.append("<p style=\"margin:0 0 12px 0;font-size:14px;line-height:1.6;color:#3f3f46;font-family:")
					.append(FONT_STACK).append(";\">")
					.append(escapedGreeting)
					.append("</p>");
		}

		html.append("<p style=\"margin:0;font-size:14px;line-height:1.6;color:#3f3f46;font-family:")
				.append(FONT_STACK).append(";\">")
				.append(escapedBody)
				.append("</p>");

		if (escapedActionUrl != null && !escapedActionUrl.isEmpty()) {
			// Primary dark CTA button
			if (escapedActionLabel != null && !escapedActionLabel.isEmpty()) {
				html.append("<table role=\"presentation\" cellpadding=\"0\" cellspacing=\"0\" border=\"0\" style=\"margin:24px 0 20px 0;\"><tr><td>");
				html.append("<a href=\"").append(escapedActionUrl).append("\" ")
						.append("style=\"display:inline-block;background-color:#18181b;color:#ffffff;font-size:14px;")
						.append("font-weight:600;line-height:1;text-decoration:none;padding:12px 22px;border-radius:8px;font-family:")
						.append(FONT_STACK).append(";\">")
						.append(escapedActionLabel)
						.append("</a>");
				html.append("</td></tr></table>");
			}

			// Copyable plain link fallback
			html.append("<p style=\"margin:0 0 6px 0;font-size:12px;line-height:1.5;color:#71717a;font-family:")
					.append(FONT_STACK).append(";\">")
					.append(escapedCopyLabel)
					.append("</p>");
			html.append("<p style=\"margin:0;padding:10px 12px;background-color:#f4f4f5;border:1px solid #e4e4e7;border-radius:8px;")
					.append("font-size:12px;line-height:1.5;word-break:break-all;font-family:").append(MONO_STACK).append(";\">")
					.append("<a href=\"").append(escapedActionUrl).append("\" style=\"color:#3f3f46;text-decoration:none;\">")
					.append(escapedActionUrl)
					.append("</a></p>");
		}

		html.append("</td></tr>");

		// Footer
		if ((escapedExpiration != null && !escapedExpiration.isEmpty())
				|| (escapedFooter != null && !escapedFooter.isEmpty())) {
			html.append("<tr><td style=\"padding:20px 32px 24px 32px;border-top:1px solid #f4f4f5;\">");
			if (escapedExpiration != null && !escapedExpiration.isEmpty()) {
				html.append("<p style=\"margin:0 0 6px 0;font-size:12px;line-height:1.5;color:#71717a;font-family:")
						.append(FONT_STACK).append(";\">")
						.append(escapedExpiration)
						.append("</p>");
			}
			if (escapedFooter != null && !escapedFooter.isEmpty()) {
				html.append("<p style=\"margin:0;font-size:12px;line-height:1.5;color:#71717a;font-family:")
						.append(FONT_STACK).append(";\">")
						.append(escapedFooter)
						.append("</p>");
			}
			html.append("</td></tr>");
		}

		html.append("</table>");
		html.append("</td></tr></table>");
		html.append("</body></html>");
		return html.toString();
	}

	private static String escape(String value) {
		return value != null ? HtmlUtils.htmlEscape(value) : "";
	}

	private static String nonBlankOr(String preferred, String fallback) {
		if (preferred != null && !preferred.isBlank()) {
			return preferred.trim();
		}
		return fallback != null ? fallback.trim() : "";
	}

}
