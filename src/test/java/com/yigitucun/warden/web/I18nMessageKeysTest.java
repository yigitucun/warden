package com.yigitucun.warden.web;

import java.io.IOException;
import java.io.Reader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Map;
import java.util.Properties;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Stream;

import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

class I18nMessageKeysTest {

	private static final Path EN_BUNDLE = Path.of("src/main/resources/messages.properties");
	private static final Path TR_BUNDLE = Path.of("src/main/resources/messages_tr.properties");
	private static final Path JTE_ROOT = Path.of("src/main/jte");

	private static final Pattern PREFIXED_KEY_LITERAL =
			Pattern.compile("\"((?:admin|account|auth|error|common)\\.[A-Za-z0-9._-]+)\"");
	private static final Pattern LOCALIZER_KEY_LITERAL =
			Pattern.compile("localizer\\.(?:localize|text)\\(\\s*\"([^\"]+)\"");

	@Test
	void enAndTrBundlesHaveExactKeyParity() throws IOException {
		Set<String> enKeys = loadKeys(EN_BUNDLE);
		Set<String> trKeys = loadKeys(TR_BUNDLE);

		Set<String> missingInTr = new TreeSet<>(enKeys);
		missingInTr.removeAll(trKeys);

		Set<String> missingInEn = new TreeSet<>(trKeys);
		missingInEn.removeAll(enKeys);

		assertThat(missingInTr)
				.as("Keys present in messages.properties but missing in messages_tr.properties")
				.isEmpty();
		assertThat(missingInEn)
				.as("Keys present in messages_tr.properties but missing in messages.properties")
				.isEmpty();
	}

	@Test
	void allStaticMessageKeysInJteTemplatesExistInBothBundles() throws IOException {
		Set<String> enKeys = loadKeys(EN_BUNDLE);
		Set<String> trKeys = loadKeys(TR_BUNDLE);

		Map<String, Set<String>> missingInEn = new TreeMap<>();
		Map<String, Set<String>> missingInTr = new TreeMap<>();

		try (Stream<Path> files = Files.walk(JTE_ROOT)) {
			for (Path file : files.filter(p -> p.toString().endsWith(".jte")).toList()) {
				String content = Files.readString(file, StandardCharsets.UTF_8);
				String relativePath = JTE_ROOT.relativize(file).toString().replace('\\', '/');
				checkPattern(content, PREFIXED_KEY_LITERAL, relativePath, enKeys, trKeys, missingInEn, missingInTr);
				checkPattern(content, LOCALIZER_KEY_LITERAL, relativePath, enKeys, trKeys, missingInEn, missingInTr);
			}
		}

		assertThat(missingInEn)
				.as("Static JTE message keys missing in messages.properties")
				.isEmpty();
		assertThat(missingInTr)
				.as("Static JTE message keys missing in messages_tr.properties")
				.isEmpty();
	}

	private static void checkPattern(
			String content,
			Pattern pattern,
			String relativePath,
			Set<String> enKeys,
			Set<String> trKeys,
			Map<String, Set<String>> missingInEn,
			Map<String, Set<String>> missingInTr
	) {
		Matcher matcher = pattern.matcher(content);
		while (matcher.find()) {
			String key = matcher.group(1);
			if (key.endsWith(".")) {
				continue;
			}
			if (!enKeys.contains(key)) {
				missingInEn.computeIfAbsent(key, ignored -> new TreeSet<>()).add(relativePath);
			}
			if (!trKeys.contains(key)) {
				missingInTr.computeIfAbsent(key, ignored -> new TreeSet<>()).add(relativePath);
			}
		}
	}

	private static Set<String> loadKeys(Path bundlePath) throws IOException {
		Properties properties = new Properties();
		try (Reader reader = Files.newBufferedReader(bundlePath, StandardCharsets.UTF_8)) {
			properties.load(reader);
		}
		return new TreeSet<>(properties.stringPropertyNames());
	}

}
