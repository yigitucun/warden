package com.yigitucun.warden.architecture;

import java.util.ArrayDeque;
import java.util.Collection;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Map;
import java.util.Queue;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;

import com.tngtech.archunit.base.DescribedPredicate;
import com.tngtech.archunit.core.domain.Dependency;
import com.tngtech.archunit.core.domain.JavaClass;
import com.tngtech.archunit.core.domain.JavaMethodCall;
import com.tngtech.archunit.core.importer.ImportOption;
import com.tngtech.archunit.junit.AnalyzeClasses;
import com.tngtech.archunit.junit.ArchTest;
import com.tngtech.archunit.lang.ArchCondition;
import com.tngtech.archunit.lang.ArchRule;
import com.tngtech.archunit.lang.ConditionEvents;
import com.tngtech.archunit.lang.SimpleConditionEvent;
import com.tngtech.archunit.library.dependencies.Slice;
import com.tngtech.archunit.library.freeze.FreezingArchRule;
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

	private static final String BASE_PACKAGE_PREFIX = "com.yigitucun.warden.";

	private static final Set<String> UNSCOPED_CRUD_METHODS = Set.of(
			"findById",
			"deleteById",
			"findAll",
			"existsById"
	);

	@ArchTest
	static final ArchRule webLayerMustNotDependOnPersistence = noClasses()
			.that().resideInAPackage("..web..")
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
			.should().dependOnClassesThat().resideInAnyPackage("..web..", "..infrastructure..")
			.because("Domain models must stay decoupled from web and infrastructure layers");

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

	/**
	 * Freezes all remaining cyclic directed edges across top-level modules ({@code com.yigitucun.warden.(*)}).
	 *
	 * <p>Unlike ArchUnit's default {@code beFreeOfCycles()} which caps Johnson's algorithm at 100 arbitrary
	 * elementary cycles when a dense legacy SCC exists, freezing intra-SCC directed module edges is 100%
	 * deterministic across builds/OSes, covers every module without blind spots, fails immediately on any new
	 * cycle or new cyclic edge, and auto-prunes edges as legacy cycles are broken.
	 */
	@ArchTest
	static final ArchRule topLevelModulesShouldBeFreeOfCycles = FreezingArchRule.freeze(
			slices()
					.matching("com.yigitucun.warden.(*)..")
					.should(beFreeOfCyclicModuleDependencies())
	);

	private static ArchCondition<Slice> beFreeOfCyclicModuleDependencies() {
		return new ArchCondition<>("be free of cyclic module dependencies") {
			private Map<String, Set<String>> cyclicEdgesBySource = Map.of();

			@Override
			public void init(Collection<Slice> allSlices) {
				Map<String, Set<String>> adjacency = new TreeMap<>();
				for (Slice slice : allSlices) {
					String source = slice.getNamePart(1);
					Set<String> targets = adjacency.computeIfAbsent(source, ignored -> new TreeSet<>());
					for (Dependency dependency : slice.getDependenciesFromSelf()) {
						String target = extractTopLevelModule(dependency.getTargetClass());
						if (target != null && !target.equals(source)) {
							targets.add(target);
						}
					}
				}

				Map<String, Set<String>> reachable = new HashMap<>();
				for (String node : adjacency.keySet()) {
					Set<String> visited = new HashSet<>();
					Queue<String> queue = new ArrayDeque<>(adjacency.getOrDefault(node, Set.of()));
					visited.addAll(queue);
					while (!queue.isEmpty()) {
						String current = queue.poll();
						for (String next : adjacency.getOrDefault(current, Set.of())) {
							if (visited.add(next)) {
								queue.add(next);
							}
						}
					}
					reachable.put(node, visited);
				}

				Map<String, Set<String>> cyclic = new TreeMap<>();
				for (Map.Entry<String, Set<String>> entry : adjacency.entrySet()) {
					String source = entry.getKey();
					for (String target : entry.getValue()) {
						if (reachable.getOrDefault(target, Set.of()).contains(source)) {
							cyclic.computeIfAbsent(source, ignored -> new TreeSet<>()).add(target);
						}
					}
				}
				this.cyclicEdgesBySource = cyclic;
			}

			@Override
			public void check(Slice slice, ConditionEvents events) {
				String source = slice.getNamePart(1);
				for (String target : this.cyclicEdgesBySource.getOrDefault(source, Set.of())) {
					events.add(SimpleConditionEvent.violated(
							slice,
							"Cyclic module dependency: " + source + " -> " + target
					));
				}
			}
		};
	}

	private static String extractTopLevelModule(JavaClass javaClass) {
		String pkg = javaClass.getPackageName();
		if (!pkg.startsWith(BASE_PACKAGE_PREFIX)) {
			return null;
		}
		String remainder = pkg.substring(BASE_PACKAGE_PREFIX.length());
		if (remainder.isEmpty()) {
			return null;
		}
		int dot = remainder.indexOf('.');
		return dot < 0 ? remainder : remainder.substring(0, dot);
	}

}
