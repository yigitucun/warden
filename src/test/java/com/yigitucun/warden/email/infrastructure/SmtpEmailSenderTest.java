package com.yigitucun.warden.email.infrastructure;

import java.io.BufferedReader;
import java.io.BufferedWriter;
import java.io.InputStreamReader;
import java.io.OutputStreamWriter;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.Properties;
import java.util.UUID;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

import ch.qos.logback.classic.Level;
import ch.qos.logback.classic.Logger;
import ch.qos.logback.classic.spi.ILoggingEvent;
import ch.qos.logback.core.read.ListAppender;
import com.yigitucun.warden.email.application.EmailDeliveryException;
import com.yigitucun.warden.email.application.RealmSmtpService;
import com.yigitucun.warden.email.domain.RealmSmtpSettings;
import com.yigitucun.warden.outbound.OutboundUrlValidator;
import com.yigitucun.warden.outbound.PinnedAddressSocketFactory;
import com.yigitucun.warden.outbound.PinnedAddressSslSocketFactory;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.slf4j.LoggerFactory;
import org.springframework.mail.javamail.JavaMailSenderImpl;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

class SmtpEmailSenderTest {

	private final RealmSmtpService realmSmtpService = mock(RealmSmtpService.class);
	private final SmtpEmailSender sender = new SmtpEmailSender(realmSmtpService);

	@Test
	void configuresStartTlsWithAuthAndTrimsCredentials() {
		RealmSmtpSettings settings = new RealmSmtpSettings(
				UUID.randomUUID(),
				true,
				"smtp.gmail.com",
				587,
				"  user@gmail.com  ",
				"encrypted-value",
				"user@gmail.com",
				"Warden",
				true,
				false,
				Instant.now()
		);
		when(realmSmtpService.decryptPassword(settings)).thenReturn(Optional.of("  abcd efgh ijkl mnop  "));

		JavaMailSenderImpl mailSender = sender.createMailSender(settings);

		assertThat(mailSender.getHost()).isEqualTo("smtp.gmail.com");
		assertThat(mailSender.getPort()).isEqualTo(587);
		assertThat(mailSender.getUsername()).isEqualTo("user@gmail.com");
		assertThat(mailSender.getPassword()).isEqualTo("abcd efgh ijkl mnop");

		Properties props = mailSender.getJavaMailProperties();
		assertThat(props.getProperty("mail.smtp.auth")).isEqualTo("true");
		assertThat(props.getProperty("mail.smtp.starttls.enable")).isEqualTo("true");
		assertThat(props.getProperty("mail.smtp.starttls.required")).isEqualTo("true");
		assertThat(props.getProperty("mail.smtp.ssl.enable")).isEqualTo("false");
		assertThat(props.getProperty("mail.smtp.ssl.checkserveridentity")).isEqualTo("true");
	}

	@Test
	void disablesStartTlsWhenImplicitSslIsEnabled() {
		RealmSmtpSettings settings = new RealmSmtpSettings(
				UUID.randomUUID(),
				true,
				"smtp.gmail.com",
				465,
				"user@gmail.com",
				"encrypted-value",
				"user@gmail.com",
				"Warden",
				true,
				true,
				Instant.now()
		);
		when(realmSmtpService.decryptPassword(settings)).thenReturn(Optional.of("app-password"));

		JavaMailSenderImpl mailSender = sender.createMailSender(settings);
		Properties props = mailSender.getJavaMailProperties();

		assertThat(props.getProperty("mail.smtp.ssl.enable")).isEqualTo("true");
		assertThat(props.getProperty("mail.smtp.starttls.enable")).isEqualTo("false");
		assertThat(props.getProperty("mail.smtp.starttls.required")).isEqualTo("false");
	}

	@Test
	void configuresPlainUnauthenticatedSmtpForSingleLabelHostWithoutDecryptingPassword() {
		RealmSmtpSettings settings = new RealmSmtpSettings(
				UUID.randomUUID(),
				true,
				"mailpit",
				1025,
				"   ",
				"stale-encrypted-value",
				"noreply@warden.local",
				"Warden",
				false,
				false,
				Instant.now()
		);

		JavaMailSenderImpl mailSender = sender.createMailSender(settings);

		assertThat(mailSender.getHost()).isEqualTo("mailpit");
		assertThat(mailSender.getPort()).isEqualTo(1025);
		assertThat(mailSender.getUsername()).isNull();
		assertThat(mailSender.getPassword()).isNull();
		verifyNoInteractions(realmSmtpService);

		Properties props = mailSender.getJavaMailProperties();
		assertThat(props.getProperty("mail.smtp.auth")).isEqualTo("false");
		assertThat(props.getProperty("mail.smtp.sasl.enable")).isEqualTo("false");
		assertThat(props.getProperty("mail.smtp.starttls.enable")).isEqualTo("false");
		assertThat(props.getProperty("mail.smtp.starttls.required")).isEqualTo("false");
		assertThat(props.getProperty("mail.smtp.ssl.enable")).isEqualTo("false");
	}

	@Test
	void sendsPlainUnauthenticatedMultipartEmailWithoutAuthOrStartTls() throws Exception {
		List<String> commands = new CopyOnWriteArrayList<>();
		try (ServerSocket serverSocket = new ServerSocket(0, 1, InetAddress.getLoopbackAddress());
				ExecutorService executor = Executors.newSingleThreadExecutor()) {
			int port = serverSocket.getLocalPort();
			Future<?> serverTask = executor.submit(() -> {
				try (Socket socket = serverSocket.accept();
						BufferedReader reader = new BufferedReader(new InputStreamReader(socket.getInputStream(), StandardCharsets.UTF_8));
						BufferedWriter writer = new BufferedWriter(new OutputStreamWriter(socket.getOutputStream(), StandardCharsets.UTF_8))) {
					writer.write("220 mailpit.local ESMTP Mock\r\n");
					writer.flush();

					String line;
					boolean inData = false;
					while ((line = reader.readLine()) != null) {
						if (inData) {
							if (".".equals(line)) {
								inData = false;
								writer.write("250 2.0.0 Ok\r\n");
								writer.flush();
							}
							continue;
						}
						commands.add(line);
						String upper = line.toUpperCase(java.util.Locale.ROOT);
						if (upper.startsWith("EHLO") || upper.startsWith("HELO")) {
							writer.write("250-mailpit.local\r\n250 OK\r\n");
						}
						else if (upper.startsWith("MAIL FROM:") || upper.startsWith("RCPT TO:") || upper.startsWith("RSET") || upper.startsWith("NOOP")) {
							writer.write("250 2.1.0 Ok\r\n");
						}
						else if (upper.equals("DATA")) {
							inData = true;
							writer.write("354 End data with <CR><LF>.<CR><LF>\r\n");
						}
						else if (upper.equals("QUIT")) {
							writer.write("221 2.0.0 Bye\r\n");
							writer.flush();
							break;
						}
						else {
							writer.write("250 OK\r\n");
						}
						writer.flush();
					}
				}
				return null;
			});

			RealmSmtpSettings settings = new RealmSmtpSettings(
					UUID.randomUUID(),
					true,
					"127.0.0.1",
					port,
					"",
					null,
					"noreply@warden.local",
					"Warden",
					false,
					false,
					Instant.now()
			);

			SmtpEmailSender localTestSender = new SmtpEmailSender(realmSmtpService, new OutboundUrlValidator(true));
			localTestSender.send(settings, "noreply@warden.local", "Warden", "ops@example.com", "Test", "Hello plain", "<p>Hello html</p>");
			serverTask.get(5, TimeUnit.SECONDS);

			assertThat(commands).anyMatch(cmd -> cmd.toUpperCase(java.util.Locale.ROOT).startsWith("MAIL FROM:"));
			assertThat(commands).anyMatch(cmd -> cmd.toUpperCase(java.util.Locale.ROOT).startsWith("RCPT TO:"));
			assertThat(commands).noneMatch(cmd -> cmd.toUpperCase(java.util.Locale.ROOT).startsWith("AUTH"));
			assertThat(commands).noneMatch(cmd -> cmd.toUpperCase(java.util.Locale.ROOT).startsWith("STARTTLS"));
		}
	}

	@Test
	void logsWarningWithProviderHostPortAndExceptionWithoutLeakingPassword() throws Exception {
		int closedPort;
		try (ServerSocket socket = new ServerSocket(0, 1, InetAddress.getLoopbackAddress())) {
			closedPort = socket.getLocalPort();
		}

		Logger logger = (Logger) LoggerFactory.getLogger(SmtpEmailSender.class);
		ListAppender<ILoggingEvent> appender = new ListAppender<>();
		appender.start();
		logger.addAppender(appender);

		String secretPassword = "super-secret-smtp-password-never-log";
		RealmSmtpSettings settings = new RealmSmtpSettings(
				UUID.randomUUID(),
				true,
				"127.0.0.1",
				closedPort,
				"mailer@example.com",
				"v1:encrypted",
				"noreply@example.com",
				"Warden",
				false,
				false,
				Instant.now()
		);
		when(realmSmtpService.decryptPassword(settings)).thenReturn(Optional.of(secretPassword));

		SmtpEmailSender localTestSender = new SmtpEmailSender(realmSmtpService, new OutboundUrlValidator(true));
		try {
			assertThatThrownBy(() -> localTestSender.send(
					settings,
					"noreply@example.com",
					"Warden",
					"ops@example.com",
					"Test",
					"Body",
					null
			)).isInstanceOf(EmailDeliveryException.class);

			assertThat(appender.list).isNotEmpty();
			ILoggingEvent event = appender.list.getFirst();
			assertThat(event.getLevel()).isEqualTo(Level.WARN);
			assertThat(event.getFormattedMessage())
					.contains("SMTP")
					.contains("127.0.0.1:" + closedPort)
					.contains("Mail")
					.doesNotContain(secretPassword);
		}
		finally {
			logger.detachAppender(appender);
		}
	}

	@ParameterizedTest
	@ValueSource(strings = {
			"127.0.0.1",
			"::1",
			"[::1]",
			"localhost",
			"169.254.169.254",
			"10.0.0.1",
			"172.16.0.1",
			"192.168.1.10",
			"fc00::1",
			"mail.internal",
			"relay.local",
			"2130706433"
	})
	void rejectsDisallowedSmtpHostsWhenAllowInsecureTargetsIsFalse(String blockedHost) {
		RealmSmtpSettings settings = new RealmSmtpSettings(
				UUID.randomUUID(),
				true,
				blockedHost,
				587,
				"",
				null,
				"noreply@example.com",
				"Warden",
				true,
				false,
				Instant.now()
		);

		assertThatThrownBy(() -> sender.send(
				settings,
				"noreply@example.com",
				"Warden",
				"ops@example.com",
				"Test",
				"Body",
				null
		))
				.isInstanceOf(EmailDeliveryException.class)
				.hasMessageContaining("SMTP host is not allowed");
		verifyNoInteractions(realmSmtpService);
	}

	@Test
	void pinsJavaMailSocketToPreValidatedAddressAndPreventsDnsRebinding() throws Exception {
		List<String> commands = new CopyOnWriteArrayList<>();
		try (ServerSocket serverSocket = new ServerSocket(0, 1, InetAddress.getLoopbackAddress());
				ExecutorService executor = Executors.newSingleThreadExecutor()) {
			int port = serverSocket.getLocalPort();
			Future<?> serverTask = executor.submit(() -> {
				try (Socket socket = serverSocket.accept();
						BufferedReader reader = new BufferedReader(new InputStreamReader(socket.getInputStream(), StandardCharsets.UTF_8));
						BufferedWriter writer = new BufferedWriter(new OutputStreamWriter(socket.getOutputStream(), StandardCharsets.UTF_8))) {
					writer.write("220 pinned.test ESMTP Mock\r\n");
					writer.flush();

					String line;
					boolean inData = false;
					while ((line = reader.readLine()) != null) {
						if (inData) {
							if (".".equals(line)) {
								inData = false;
								writer.write("250 2.0.0 Ok\r\n");
								writer.flush();
							}
							continue;
						}
						commands.add(line);
						String upper = line.toUpperCase(java.util.Locale.ROOT);
						if (upper.startsWith("EHLO") || upper.startsWith("HELO")) {
							writer.write("250-pinned.test\r\n250 OK\r\n");
						}
						else if (upper.equals("DATA")) {
							inData = true;
							writer.write("354 End data with <CR><LF>.<CR><LF>\r\n");
						}
						else if (upper.equals("QUIT")) {
							writer.write("221 2.0.0 Bye\r\n");
							writer.flush();
							break;
						}
						else {
							writer.write("250 OK\r\n");
						}
						writer.flush();
					}
				}
				return null;
			});

			AtomicInteger dnsCalls = new AtomicInteger();
			OutboundUrlValidator.DnsResolver rebindingResolver = host -> {
				int call = dnsCalls.incrementAndGet();
				if (call == 1) {
					return new InetAddress[] { InetAddress.getLoopbackAddress() };
				}
				return new InetAddress[] { InetAddress.getByName("169.254.169.254") };
			};
			// Hostname does not exist in OS DNS; JavaMail only connects if the socket is pinned to the pre-resolved IP.
			SmtpEmailSender pinnedSender = new SmtpEmailSender(
					realmSmtpService,
					new OutboundUrlValidator(true, rebindingResolver)
			);
			RealmSmtpSettings settings = new RealmSmtpSettings(
					UUID.randomUUID(),
					true,
					"smtp-pinned-nonexistent.example.invalid",
					port,
					"",
					null,
					"noreply@example.com",
					"Warden",
					false,
					false,
					Instant.now()
			);

			pinnedSender.send(settings, "noreply@example.com", "Warden", "ops@example.com", "Pinned", "Hello", null);
			serverTask.get(5, TimeUnit.SECONDS);

			assertThat(dnsCalls.get()).isEqualTo(1);
			assertThat(commands).anyMatch(cmd -> cmd.toUpperCase(java.util.Locale.ROOT).startsWith("MAIL FROM:"));
		}
	}

	@Test
	void configuresPinnedSocketFactoriesAndHostnameVerificationForStartTlsAndImplicitSsl() throws Exception {
		InetAddress pinnedIp = InetAddress.getByName("93.184.216.34");

		RealmSmtpSettings startTlsSettings = new RealmSmtpSettings(
				UUID.randomUUID(), true, "smtp.example.com", 587, "", null,
				"noreply@example.com", "Warden", true, false, Instant.now()
		);
		Properties startTlsProps = sender.createMailSender(startTlsSettings, pinnedIp).getJavaMailProperties();
		assertThat(startTlsProps.get("mail.smtp.socketFactory")).isInstanceOf(PinnedAddressSocketFactory.class);
		assertThat(((PinnedAddressSocketFactory) startTlsProps.get("mail.smtp.socketFactory")).pinnedAddress())
				.isEqualTo(pinnedIp);
		assertThat(startTlsProps.get("mail.smtp.ssl.socketFactory")).isInstanceOf(PinnedAddressSslSocketFactory.class);
		assertThat(startTlsProps.getProperty("mail.smtp.socketFactory.fallback")).isEqualTo("false");
		assertThat(startTlsProps.getProperty("mail.smtp.ssl.socketFactory.fallback")).isEqualTo("false");
		assertThat(startTlsProps.getProperty("mail.smtp.ssl.checkserveridentity")).isEqualTo("true");

		RealmSmtpSettings implicitSslSettings = new RealmSmtpSettings(
				UUID.randomUUID(), true, "smtp.example.com", 465, "", null,
				"noreply@example.com", "Warden", false, true, Instant.now()
		);
		Properties sslProps = sender.createMailSender(implicitSslSettings, pinnedIp).getJavaMailProperties();
		assertThat(sslProps.get("mail.smtp.socketFactory")).isInstanceOf(PinnedAddressSocketFactory.class);
		assertThat(sslProps.get("mail.smtp.ssl.socketFactory")).isInstanceOf(PinnedAddressSocketFactory.class);
		assertThat(((PinnedAddressSocketFactory) sslProps.get("mail.smtp.ssl.socketFactory")).pinnedAddress())
				.isEqualTo(pinnedIp);
		assertThat(sslProps.getProperty("mail.smtp.ssl.checkserveridentity")).isEqualTo("true");
	}

}
