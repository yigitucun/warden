package com.yigitucun.warden.security.infrastructure;

import com.yigitucun.warden.realm.application.RealmContext;
import com.yigitucun.warden.realm.domain.Realm;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.context.annotation.ImportRuntimeHints;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.config.annotation.web.configurers.SessionManagementConfigurer;
import org.springframework.security.web.SecurityFilterChain;

@Configuration(proxyBeanMethods = false)
@EnableWebSecurity
@ImportRuntimeHints(WardenRuntimeHints.class)
public class SecurityConfiguration {

	@Bean
	SecurityFilterChain securityFilterChain(HttpSecurity http) throws Exception {
		http
				.authorizeHttpRequests(authorize -> authorize
						.requestMatchers("/actuator/health", "/actuator/health/**").permitAll()
						.requestMatchers("/css/**", "/js/**", "/fonts/**", "/images/**").permitAll()
						.requestMatchers("/realms/{realm}/login").permitAll()
						.requestMatchers("/admin", "/admin/**").authenticated()
						.anyRequest().authenticated()
				)
				.formLogin(form -> form
						.loginPage("/realms/{realm}/login")
						.loginProcessingUrl("/realms/{realm}/login")
						.failureHandler((request, response, exception) -> {
							String realmName = currentRealmNameOrMaster();
							response.sendRedirect(request.getContextPath() + "/realms/" + realmName + "/login?error");
						})
				)
				.logout(logout -> logout
						.logoutUrl("/realms/{realm}/logout")
						.logoutSuccessHandler((request, response, authentication) -> {
							String realmName = currentRealmNameOrMaster();
							response.sendRedirect(request.getContextPath() + "/realms/" + realmName + "/login?logout");
						})
				)
				.exceptionHandling(exceptions -> exceptions
						.authenticationEntryPoint((request, response, authException) -> {
							String realmName = currentRealmNameOrMaster();
							response.sendRedirect(request.getContextPath() + "/realms/" + realmName + "/login");
						})
				)
				.sessionManagement(session -> session
						.sessionFixation(SessionManagementConfigurer.SessionFixationConfigurer::changeSessionId)
				);

		return http.build();
	}

	private static String currentRealmNameOrMaster() {
		return RealmContext.currentOptional()
				.map(Realm::name)
				.orElse(Realm.MASTER_NAME);
	}

}
