package com.yigitucun.warden.client.application;

public record ClientQuickstartSnippets(
		String issuerUri,
		String defaultTab,
		String springBootYaml,
		String spaFetchJs,
		String curlCommand,
		String nativeCliSnippet
) {

	public static final String TAB_SPRING_BOOT = "spring-boot";
	public static final String TAB_SPA = "spa";
	public static final String TAB_CURL = "curl";
	public static final String TAB_NATIVE = "native";

	public String snippetForTab(String tab) {
		String effectiveTab = tab == null ? this.defaultTab : tab;
		return switch (effectiveTab) {
			case TAB_SPRING_BOOT -> this.springBootYaml;
			case TAB_SPA -> this.spaFetchJs;
			case TAB_CURL -> this.curlCommand;
			case TAB_NATIVE -> this.nativeCliSnippet;
			default -> switch (this.defaultTab == null ? TAB_SPRING_BOOT : this.defaultTab) {
				case TAB_SPRING_BOOT -> this.springBootYaml;
				case TAB_SPA -> this.spaFetchJs;
				case TAB_CURL -> this.curlCommand;
				case TAB_NATIVE -> this.nativeCliSnippet;
				default -> this.springBootYaml;
			};
		};
	}

}
