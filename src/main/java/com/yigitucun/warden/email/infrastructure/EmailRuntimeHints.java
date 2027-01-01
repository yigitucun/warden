package com.yigitucun.warden.email.infrastructure;

import com.yigitucun.warden.email.domain.EmailProviderType;
import com.yigitucun.warden.email.domain.EmailTemplateKey;
import org.springframework.aot.hint.MemberCategory;
import org.springframework.aot.hint.RuntimeHints;
import org.springframework.aot.hint.RuntimeHintsRegistrar;
import org.springframework.aot.hint.TypeReference;

public class EmailRuntimeHints implements RuntimeHintsRegistrar {

	private static final MemberCategory[] REFLECTION_CATEGORIES = {
			MemberCategory.INVOKE_DECLARED_CONSTRUCTORS,
			MemberCategory.INVOKE_DECLARED_METHODS,
			MemberCategory.ACCESS_DECLARED_FIELDS
	};

	@Override
	public void registerHints(RuntimeHints hints, ClassLoader classLoader) {
		for (Class<?> type : new Class<?>[] { EmailProviderType.class, EmailTemplateKey.class }) {
			hints.reflection().registerType(type, builder -> builder
					.withJavaSerialization(true)
					.withMembers(REFLECTION_CATEGORIES));
		}

		// Jakarta Mail / Angus Mail & Activation SPI loaded via generic FactoryFinder.find(...)
		for (String typeName : new String[] {
				"org.eclipse.angus.mail.util.MailStreamProvider",
				"org.eclipse.angus.mail.smtp.SMTPProvider",
				"org.eclipse.angus.mail.smtp.SMTPSSLProvider",
				"org.eclipse.angus.mail.smtp.SMTPTransport",
				"org.eclipse.angus.mail.smtp.SMTPSSLTransport",
				"org.eclipse.angus.mail.handlers.text_plain",
				"org.eclipse.angus.mail.handlers.text_html",
				"org.eclipse.angus.mail.handlers.text_xml",
				"org.eclipse.angus.mail.handlers.multipart_mixed",
				"org.eclipse.angus.mail.handlers.message_rfc822",
				"org.eclipse.angus.activation.MailcapRegistryProviderImpl",
				"org.eclipse.angus.activation.MimeTypeRegistryProviderImpl",
				"jakarta.mail.internet.MimeMessage"
		}) {
			hints.reflection().registerType(TypeReference.of(typeName), builder -> builder
					.withMembers(REFLECTION_CATEGORIES));
		}

		hints.resources().registerPattern("META-INF/services/jakarta.mail.Provider");
		hints.resources().registerPattern("META-INF/services/jakarta.mail.util.StreamProvider");
		hints.resources().registerPattern("META-INF/services/jakarta.activation.spi.MailcapRegistryProvider");
		hints.resources().registerPattern("META-INF/services/jakarta.activation.spi.MimeTypeRegistryProvider");
		hints.resources().registerPattern("META-INF/jakarta.default.providers");
		hints.resources().registerPattern("META-INF/jakarta.providers");
		hints.resources().registerPattern("META-INF/javamail.default.providers");
		hints.resources().registerPattern("META-INF/javamail.providers");
		hints.resources().registerPattern("META-INF/jakarta.default.address.map");
		hints.resources().registerPattern("META-INF/jakarta.address.map");
		hints.resources().registerPattern("META-INF/javamail.default.address.map");
		hints.resources().registerPattern("META-INF/javamail.address.map");
		hints.resources().registerPattern("META-INF/jakarta.charset.map");
		hints.resources().registerPattern("META-INF/javamail.charset.map");
		hints.resources().registerPattern("META-INF/jakarta.mailcap");
		hints.resources().registerPattern("META-INF/jakarta.mailcap.default");
		hints.resources().registerPattern("META-INF/mailcap");
		hints.resources().registerPattern("META-INF/mailcap.default");
		hints.resources().registerPattern("META-INF/jakarta.mime.types");
		hints.resources().registerPattern("META-INF/jakarta.mimetypes.default");
		hints.resources().registerPattern("META-INF/mime.types");
		hints.resources().registerPattern("META-INF/mimetypes.default");
	}

}
