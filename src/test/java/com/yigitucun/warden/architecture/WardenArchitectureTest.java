package com.yigitucun.warden.architecture;

import java.util.Set;

import com.tngtech.archunit.base.DescribedPredicate;
import com.tngtech.archunit.core.domain.JavaClass;
import com.tngtech.archunit.core.domain.JavaMethodCall;
import com.tngtech.archunit.core.importer.ImportOption;
import com.tngtech.archunit.junit.AnalyzeClasses;
import com.tngtech.archunit.junit.ArchTest;
import com.tngtech.archunit.lang.ArchRule;
import com.yigitucun.warden.realm.infrastructure.RealmRepository;
import org.springframework.data.repository.CrudRepository;
import org.springframework.data.repository.Repository;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.core.simple.JdbcClient;

import static com.tngtech.archunit.lang.syntax.ArchRuleDefinition.classes;
import static com.tngtech.archunit.lang.syntax.ArchRuleDefinition.noClasses;
import static com.tngtech.archunit.library.dependencies.SlicesRuleDefinition.slices;

/**
 * Fast, pure-JUnit architectural guardrails (no Spring context).
 */
@AnalyzeClasses(
		packages = "com.yigitucun.warden",
		importOptions = ImportOption.DoNotIncludeTests.class
)
class WardenArchitectureTest {

	private static final Set<String> UNSCOPED_CRUD_METHODS = Set.of(
			"findById",
			"deleteById",
			"findAll",
			"existsById"
	);

	@ArchTest
	static final ArchRule webLayerMustNotDependOnPersistence = noClasses()
			.that().resideInAnyPackage("..web..", "..filter..")
			.should().dependOnClassesThat(
					JavaClass.Predicates.simpleNameEndingWith("Repository")
							.and(JavaClass.Predicates.resideInAPackage("com.yigitucun.warden.."))
							.or(JavaClass.Predicates.assignableTo(Repository.class))
							.or(JavaClass.Predicates.assignableTo(JdbcClient.class))
							.or(JavaClass.Predicates.assignableTo(JdbcTemplate.class))
			)
			.because("Web controllers and filters must go through application services rather than repositories or JDBC directly");

	@ArchTest
	static final ArchRule domainLayerMustNotDependOnWebOrInfrastructure = noClasses()
			.that().resideInAPackage("..domain..")
			.should().dependOnClassesThat().resideInAnyPackage("..web..", "..filter..", "..infrastructure..")
			.because("Domain models must stay decoupled from web, filter, and infrastructure layers");

	@ArchTest
	static final ArchRule tenantScopedCrudRepositoriesMustNotUseUnscopedMethods = noClasses()
			.that().resideOutsideOfPackage("com.yigitucun.warden.realm..")
			.should().callMethodWhere(new DescribedPredicate<>("unscoped CrudRepository method on a tenant-scoped repository") {
				@Override
				public boolean test(JavaMethodCall call) {
					if (!UNSCOPED_CRUD_METHODS.contains(call.getName())) {
						return false;
					}
					int parameterCount = call.getTarget().getRawParameterTypes().size();
					if ("findAll".equals(call.getName()) ? parameterCount != 0 : parameterCount != 1) {
						return false;
					}
					JavaClass targetOwner = call.getTargetOwner();
					if (targetOwner.isEquivalentTo(RealmRepository.class)) {
						return false;
					}
					return targetOwner.isAssignableTo(CrudRepository.class);
				}
			})
			.because("Tenant-scoped repositories must only be queried or deleted using explicit realm-scoped methods");

	@ArchTest
	static final ArchRule realmModuleMustNotDependOnFeatureModules = classes()
			.that().resideInAPackage("com.yigitucun.warden.realm..")
			.should().onlyDependOnClassesThat(
					JavaClass.Predicates.resideOutsideOfPackage("com.yigitucun.warden..")
							.or(JavaClass.Predicates.resideInAnyPackage(
									"com.yigitucun.warden.realm..",
									"com.yigitucun.warden.cache.."
							))
			)
			.because("Core realm module must stay free of feature-module dependencies (orchestration belongs in realmconfig)");

	@ArchTest
	static final ArchRule apiModuleMustNotBeDependedOnByOtherFeatureModules = noClasses()
			.that().resideOutsideOfPackages(
					"com.yigitucun.warden.api..",
					"com.yigitucun.warden.aot.."
			)
			.should().dependOnClassesThat().resideInAPackage("com.yigitucun.warden.api..")
			.because("REST API is a top-level delivery layer; shared constants belong in lower-level domain modules");

	@ArchTest
	static final ArchRule aotModuleMustNotBeDependedOnByFeatureModules = noClasses()
			.that().resideInAPackage("com.yigitucun.warden.(*)..")
			.and().resideOutsideOfPackage("com.yigitucun.warden.aot..")
			.should().dependOnClassesThat().resideInAPackage("com.yigitucun.warden.aot..")
			.because("GraalVM runtime hints live in the root aot package and must only be imported by WardenApplication");

	@ArchTest
	static final ArchRule topLevelModulesShouldBeFreeOfCycles = slices()
			.matching("com.yigitucun.warden.(*)..")
			.should().beFreeOfCycles()
			.because("Top-level feature modules must form a strict DAG with zero package cycles");

}
