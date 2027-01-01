package com.yigitucun.warden.architecture;

import java.util.List;

import com.tngtech.archunit.core.domain.JavaClass;
import com.yigitucun.warden.WardenApplication;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.springframework.modulith.core.ApplicationModule;
import org.springframework.modulith.core.ApplicationModules;
import org.springframework.modulith.core.NamedInterface;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Spring Modulith structural boundary verification across all Warden application modules.
 *
 * <p>The root {@code com.yigitucun.warden.aot} package is temporarily excluded until
 * {@code WardenRuntimeHints} is decomposed into per-module registrars in the follow-up PR.
 */
class WardenModulithTest {

	private static ApplicationModules modules;

	@BeforeAll
	static void loadModules() {
		modules = ApplicationModules.of(
				WardenApplication.class,
				JavaClass.Predicates.resideInAPackage("com.yigitucun.warden.aot..")
		);
	}

	@AfterAll
	static void releaseModules() {
		// Release strong reference to the ArchUnit bytecode model before Spring integration tests run.
		modules = null;
	}

	@Test
	void verifyApplicationModules() {
		modules.verify();
	}

	@Test
	void foundationalModulesHaveZeroOutgoingDependencies() {
		for (String moduleName : List.of("audit", "cache", "lifecycle", "outbound")) {
			ApplicationModule module = modules.getModuleByName(moduleName)
					.orElseThrow(() -> new AssertionError("Expected application module: " + moduleName));
			assertThat(module.getDirectDependencies(modules).stream())
					.as("Foundational module '%s' must have zero outgoing module dependencies", moduleName)
					.isEmpty();
		}
	}

	@Test
	void internalWebAndInfrastructurePackagesAreNotExposed() {
		for (ApplicationModule module : modules) {
			List<String> exposedNames = module.getNamedInterfaces().stream()
					.map(NamedInterface::getName)
					.toList();
			assertThat(exposedNames)
					.as("Module '%s' must not expose internal 'web' or 'infrastructure' packages", module.getIdentifier())
					.doesNotContain("web", "infrastructure");
		}
	}

}
