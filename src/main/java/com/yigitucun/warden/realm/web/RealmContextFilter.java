package com.yigitucun.warden.realm.web;

import java.io.IOException;
import java.util.Optional;

import com.yigitucun.warden.realm.application.RealmContext;
import com.yigitucun.warden.realm.application.RealmService;
import com.yigitucun.warden.realm.domain.Realm;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.core.Ordered;
import org.springframework.core.annotation.Order;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

@Component
@Order(Ordered.HIGHEST_PRECEDENCE + 10)
public class RealmContextFilter extends OncePerRequestFilter {

	private static final String REALMS_PREFIX = "/realms/";
	private static final String OAUTH_METADATA_REALMS_PREFIX = "/.well-known/oauth-authorization-server/realms/";

	private final RealmService realmService;

	public RealmContextFilter(RealmService realmService) {
		this.realmService = realmService;
	}

	@Override
	protected void doFilterInternal(
			HttpServletRequest request,
			HttpServletResponse response,
			FilterChain filterChain
	) throws ServletException, IOException {
		String path = request.getRequestURI().substring(request.getContextPath().length());
		String remainder;
		if (path.startsWith(REALMS_PREFIX)) {
			remainder = path.substring(REALMS_PREFIX.length());
		}
		else if (path.startsWith(OAUTH_METADATA_REALMS_PREFIX)) {
			remainder = path.substring(OAUTH_METADATA_REALMS_PREFIX.length());
		}
		else {
			filterChain.doFilter(request, response);
			return;
		}
		int slashIndex = remainder.indexOf('/');
		String slug = slashIndex >= 0 ? remainder.substring(0, slashIndex) : remainder;

		if (slug.isEmpty()) {
			response.sendError(HttpServletResponse.SC_NOT_FOUND);
			return;
		}

		Optional<Realm> realm = realmService.findByName(slug);
		if (realm.isEmpty() || !realm.get().enabled()) {
			response.sendError(HttpServletResponse.SC_NOT_FOUND);
			return;
		}

		try {
			RealmContext.callWith(realm.get(), () -> {
				filterChain.doFilter(request, response);
				return null;
			});
		}
		catch (ServletException | IOException | RuntimeException ex) {
			throw ex;
		}
		catch (Exception ex) {
			throw new ServletException(ex);
		}
	}

}
