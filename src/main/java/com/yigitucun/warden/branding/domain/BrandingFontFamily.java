package com.yigitucun.warden.branding.domain;

import java.util.List;
import java.util.Locale;

import org.jspecify.annotations.Nullable;

/**
 * Curated catalog of self-hosted OFL variable fonts plus the zero-download system stack.
 *
 * <p>All non-system fonts are bundled as variable {@code .woff2} files under
 * {@code /fonts/} with {@code latin} and {@code latin-ext} subsets (including full Turkish
 * glyph coverage) so Warden operates 100% self-hosted without external font CDNs.
 */
public enum BrandingFontFamily {

	SYSTEM(
			"system",
			"System UI",
			"system",
			"ui-sans-serif, system-ui, -apple-system, BlinkMacSystemFont, \"Segoe UI\", Roboto, sans-serif",
			null,
			null,
			null
	),
	INTER(
			"inter",
			"Inter",
			"sans",
			"\"Inter\", ui-sans-serif, system-ui, sans-serif",
			"100 900",
			"/fonts/inter-latin.woff2",
			"/fonts/inter-latin-ext.woff2"
	),
	GEIST(
			"geist",
			"Geist",
			"sans",
			"\"Geist\", ui-sans-serif, system-ui, sans-serif",
			"100 900",
			"/fonts/geist.woff2",
			null
	),
	PLUS_JAKARTA_SANS(
			"plus-jakarta-sans",
			"Plus Jakarta Sans",
			"sans",
			"\"Plus Jakarta Sans\", ui-sans-serif, system-ui, sans-serif",
			"200 800",
			"/fonts/plus-jakarta-sans-latin.woff2",
			"/fonts/plus-jakarta-sans-latin-ext.woff2"
	),
	DM_SANS(
			"dm-sans",
			"DM Sans",
			"sans",
			"\"DM Sans\", ui-sans-serif, system-ui, sans-serif",
			"100 1000",
			"/fonts/dm-sans-latin.woff2",
			"/fonts/dm-sans-latin-ext.woff2"
	),
	MANROPE(
			"manrope",
			"Manrope",
			"sans",
			"\"Manrope\", ui-sans-serif, system-ui, sans-serif",
			"200 800",
			"/fonts/manrope-latin.woff2",
			"/fonts/manrope-latin-ext.woff2"
	),
	OUTFIT(
			"outfit",
			"Outfit",
			"sans",
			"\"Outfit\", ui-sans-serif, system-ui, sans-serif",
			"100 900",
			"/fonts/outfit-latin.woff2",
			"/fonts/outfit-latin-ext.woff2"
	),
	IBM_PLEX_SANS(
			"ibm-plex-sans",
			"IBM Plex Sans",
			"sans",
			"\"IBM Plex Sans\", ui-sans-serif, system-ui, sans-serif",
			"100 700",
			"/fonts/ibm-plex-sans-latin.woff2",
			"/fonts/ibm-plex-sans-latin-ext.woff2"
	),
	SOURCE_SANS_3(
			"source-sans-3",
			"Source Sans 3",
			"sans",
			"\"Source Sans 3\", ui-sans-serif, system-ui, sans-serif",
			"200 900",
			"/fonts/source-sans-3-latin.woff2",
			"/fonts/source-sans-3-latin-ext.woff2"
	),
	LORA(
			"lora",
			"Lora",
			"serif",
			"\"Lora\", ui-serif, Georgia, Cambria, \"Times New Roman\", serif",
			"400 700",
			"/fonts/lora-latin.woff2",
			"/fonts/lora-latin-ext.woff2"
	),
	JETBRAINS_MONO(
			"jetbrains-mono",
			"JetBrains Mono",
			"mono",
			"\"JetBrains Mono\", ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace",
			"100 800",
			"/fonts/jetbrains-mono-latin.woff2",
			"/fonts/jetbrains-mono-latin-ext.woff2"
	);

	private final String id;
	private final String displayName;
	private final String category;
	private final String cssFamily;
	private final @Nullable String fontWeightRange;
	private final @Nullable String latinFontPath;
	private final @Nullable String latinExtFontPath;

	BrandingFontFamily(
			String id,
			String displayName,
			String category,
			String cssFamily,
			@Nullable String fontWeightRange,
			@Nullable String latinFontPath,
			@Nullable String latinExtFontPath
	) {
		this.id = id;
		this.displayName = displayName;
		this.category = category;
		this.cssFamily = cssFamily;
		this.fontWeightRange = fontWeightRange;
		this.latinFontPath = latinFontPath;
		this.latinExtFontPath = latinExtFontPath;
	}

	public String id() {
		return this.id;
	}

	public String displayName() {
		return this.displayName;
	}

	public String category() {
		return this.category;
	}

	public String cssFamily() {
		return this.cssFamily;
	}

	public @Nullable String fontWeightRange() {
		return this.fontWeightRange;
	}

	public @Nullable String latinFontPath() {
		return this.latinFontPath;
	}

	public @Nullable String latinExtFontPath() {
		return this.latinExtFontPath;
	}

	public boolean isSelfHosted() {
		return this != SYSTEM;
	}

	public List<String> fontPaths() {
		if (this.latinFontPath == null) {
			return List.of();
		}
		if (this.latinExtFontPath == null) {
			return List.of(this.latinFontPath);
		}
		return List.of(this.latinFontPath, this.latinExtFontPath);
	}

	public static BrandingFontFamily parse(String raw) {
		if (raw == null || raw.isBlank()) {
			throw new IllegalArgumentException("Font family must not be blank");
		}
		String trimmed = raw.trim();
		String normalizedEnum = trimmed.toUpperCase(Locale.ROOT).replace('-', '_').replace(' ', '_');
		for (BrandingFontFamily family : values()) {
			if (family.name().equals(normalizedEnum) || family.id.equalsIgnoreCase(trimmed)) {
				return family;
			}
		}
		throw new IllegalArgumentException("Unsupported font family: " + raw);
	}

}
