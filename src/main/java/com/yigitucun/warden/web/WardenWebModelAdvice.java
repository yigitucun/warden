package com.yigitucun.warden.web;

import com.yigitucun.warden.branding.application.RealmBrandingService;
import com.yigitucun.warden.branding.domain.RealmBranding;
import com.yigitucun.warden.realm.application.RealmContext;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.jspecify.annotations.Nullable;
import org.springframework.core.annotation.AnnotatedElementUtils;
import org.springframework.stereotype.Component;
import org.springframework.web.bind.annotation.ResponseBody;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.method.HandlerMethod;
import org.springframework.web.servlet.HandlerInterceptor;
import org.springframework.web.servlet.ModelAndView;

/**
 * Populates shared template attributes ({@code localizer}, {@code realmBranding}) only for
 * server-rendered HTML view responses.
 *
 * <p>Implemented as a {@link HandlerInterceptor} instead of {@code @ControllerAdvice} because
 * {@code @RestController} is meta-annotated with {@code @Controller} in Spring, which would
 * otherwise invoke {@code @ModelAttribute} methods on every REST, Forward-Auth, and Passkey
 * JSON endpoint.
 */
@Component
public class WardenWebModelAdvice implements HandlerInterceptor {

	private final WardenLocalizer localizer;
	private final RealmBrandingService realmBrandingService;

	public WardenWebModelAdvice(WardenLocalizer localizer, RealmBrandingService realmBrandingService) {
		this.localizer = localizer;
		this.realmBrandingService = realmBrandingService;
	}

	@Override
	public void postHandle(
			HttpServletRequest request,
			HttpServletResponse response,
			Object handler,
			@Nullable ModelAndView modelAndView
	) {
		if (modelAndView == null || isRedirectOrForward(modelAndView)) {
			return;
		}
		if (handler instanceof HandlerMethod handlerMethod && isNonViewHandler(handlerMethod)) {
			return;
		}
		modelAndView.getModelMap().putIfAbsent("localizer", this.localizer);
		if (!modelAndView.getModelMap().containsKey("realmBranding")) {
			RealmBranding branding = RealmContext.currentOptional()
					.map(realm -> this.realmBrandingService.getOrDefaults(realm.id()))
					.orElse(null);
			modelAndView.getModelMap().put("realmBranding", branding);
		}
	}

	private static boolean isRedirectOrForward(ModelAndView modelAndView) {
		String viewName = modelAndView.getViewName();
		return viewName != null && (viewName.startsWith("redirect:") || viewName.startsWith("forward:"));
	}

	private static boolean isNonViewHandler(HandlerMethod handlerMethod) {
		Class<?> beanType = handlerMethod.getBeanType();
		return AnnotatedElementUtils.hasAnnotation(beanType, RestController.class)
				|| AnnotatedElementUtils.hasAnnotation(beanType, ResponseBody.class)
				|| AnnotatedElementUtils.hasAnnotation(handlerMethod.getMethod(), ResponseBody.class);
	}

}
