import org.graalvm.buildtools.gradle.dsl.GraalVMExtension
import org.springframework.boot.gradle.tasks.bundling.BootBuildImage

plugins {
	java
	id("org.springframework.boot") version "4.1.4"
	id("io.spring.dependency-management") version "1.1.7"
	id("org.graalvm.buildtools.native") version "0.11.5" apply false
	id("gg.jte.gradle") version "3.2.5"
}

val nativeBuildRequested = providers.gradleProperty("native")
	.map { it.equals("true", ignoreCase = true) }
	.getOrElse(false)
	|| gradle.startParameter.taskNames.any { taskName ->
		taskName.contains("aot", ignoreCase = true)
			|| taskName.contains("native", ignoreCase = true)
			|| taskName.contains("bootBuildImage", ignoreCase = true)
	}

if (nativeBuildRequested) {
	apply(plugin = "org.graalvm.buildtools.native")
	extensions.configure<GraalVMExtension> {
		binaries.named("main") {
			buildArgs.add("-Os")
			buildArgs.add("-march=compatibility")
		}
	}
}

group = "com.yigitucun"
version = providers.gradleProperty("version")
	.orNull
	?.takeIf { it.isNotBlank() && it != "unspecified" }
	?: "0.0.0-dev"

java {
	toolchain {
		languageVersion = JavaLanguageVersion.of(25)
	}
}

repositories {
	mavenCentral()
}

dependencyManagement {
	imports {
		mavenBom("org.springframework.modulith:spring-modulith-bom:2.1.3")
	}
}

dependencies {
	implementation("org.springframework.boot:spring-boot-starter-actuator")
	implementation("io.micrometer:micrometer-registry-prometheus")
	implementation("org.springframework.boot:spring-boot-starter-data-jdbc")
	implementation("org.springframework.boot:spring-boot-starter-flyway")
	implementation("org.springframework.boot:spring-boot-starter-mail")
	implementation("org.springframework.boot:spring-boot-starter-security")
	implementation("org.springframework.boot:spring-boot-starter-security-oauth2-authorization-server")
	implementation("org.springframework.boot:spring-boot-starter-session-jdbc")
	implementation("org.springframework.boot:spring-boot-starter-validation")
	implementation("org.springframework.boot:spring-boot-starter-webmvc")
	implementation("org.springframework.modulith:spring-modulith-api")
	implementation("org.springdoc:springdoc-openapi-starter-webmvc-ui:3.3.0")
	implementation("tools.jackson.dataformat:jackson-dataformat-yaml")
	implementation("gg.jte:jte-spring-boot-starter-4:3.3.0")
	implementation("com.github.ben-manes.caffeine:caffeine")
	implementation("io.nayuki:qrcodegen:1.8.0")
	implementation("com.webauthn4j:webauthn4j-core:0.32.1.RELEASE")
	developmentOnly("org.springframework.boot:spring-boot-docker-compose")
	runtimeOnly("org.bouncycastle:bcprov-jdk18on:1.87")
	runtimeOnly("org.flywaydb:flyway-database-postgresql")
	implementation("org.postgresql:postgresql")

	testImplementation("org.springframework.boot:spring-boot-starter-actuator-test")
	testImplementation("org.springframework.boot:spring-boot-starter-data-jdbc-test")
	testImplementation("org.springframework.boot:spring-boot-starter-flyway-test")
	testImplementation("org.springframework.boot:spring-boot-starter-security-oauth2-authorization-server-test")
	testImplementation("org.springframework.boot:spring-boot-starter-security-test")
	testImplementation("org.springframework.boot:spring-boot-starter-session-jdbc-test")
	testImplementation("org.springframework.boot:spring-boot-starter-validation-test")
	testImplementation("org.springframework.boot:spring-boot-starter-webmvc-test")
	testImplementation("org.springframework.boot:spring-boot-testcontainers")
	testImplementation("org.testcontainers:testcontainers-junit-jupiter")
	testImplementation("org.testcontainers:testcontainers-postgresql")
	testImplementation("org.springframework.modulith:spring-modulith-starter-test")
	testImplementation("com.tngtech.archunit:archunit-junit5:1.5.1")
	testRuntimeOnly("org.junit.platform:junit-platform-launcher")
}

jte {
	generate()
	binaryStaticContent = true
}

tasks.named<BootBuildImage>("bootBuildImage") {
	// Optimize GraalVM Native Image for smaller executable footprint without overriding
	// Paketo buildpack defaults or other configured environment variables.
	environment.put("BP_NATIVE_IMAGE_BUILD_ARGUMENTS", "-Os -march=compatibility")
}

tasks.withType<Test> {
	useJUnitPlatform()
	maxHeapSize = "1g"
}
