package com.yigitucun.warden.web;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;

import jakarta.servlet.http.HttpServletRequest;
import org.springframework.web.context.request.RequestAttributes;
import org.springframework.web.context.request.RequestContextHolder;
import org.springframework.web.context.request.ServletRequestAttributes;
import org.springframework.web.servlet.support.RequestContextUtils;

/**
 * Immutable toast payload rendered as escaped {@code data-warden-toast} metadata
 * for Basecoat Toast notifications.
 */
public record WardenToast(String category, String title, String description) {

	public static final String REQUEST_ATTRIBUTE = WardenToast.class.getName() + ".FLASH_TOASTS";

	public static WardenToast success(String title) {
		return new WardenToast("success", title, null);
	}

	public static WardenToast info(String title) {
		return new WardenToast("info", title, null);
	}

	public static WardenToast warning(String title) {
		return new WardenToast("warning", title, null);
	}

	public static WardenToast error(String title) {
		return new WardenToast("error", title, null);
	}

	/**
	 * Extracts PRG flash status messages from the current HTTP request so layouts can
	 * render them as escaped {@code data-warden-toast} markers without threading flash
	 * parameters through every page template.
	 */
	@SuppressWarnings("unchecked")
	public static List<WardenToast> currentFlashToasts() {
		RequestAttributes attributes = RequestContextHolder.getRequestAttributes();
		if (!(attributes instanceof ServletRequestAttributes servletAttributes)) {
			return List.of();
		}
		HttpServletRequest request = servletAttributes.getRequest();
		Object resolved = request.getAttribute(REQUEST_ATTRIBUTE);
		if (resolved instanceof List<?> list) {
			return (List<WardenToast>) list;
		}
		return extractFlashToasts(request);
	}

	public static List<WardenToast> extractFlashToasts(HttpServletRequest request) {
		if (request == null) {
			return List.of();
		}
		return extractToastsFromMap(RequestContextUtils.getInputFlashMap(request));
	}

	public static List<WardenToast> extractToastsFromMap(Map<String, ?> attributes) {
		if (attributes == null || attributes.isEmpty()) {
			return List.of();
		}
		List<WardenToast> toasts = new ArrayList<>();
		for (Map.Entry<String, ?> entry : attributes.entrySet()) {
			String key = entry.getKey();
			Object value = entry.getValue();
			if (isSuccessFlashKey(key) && value instanceof String message && !message.isBlank()) {
				toasts.add(WardenToast.success(message));
			}
		}
		return toasts.isEmpty() ? List.of() : List.copyOf(toasts);
	}

	public static boolean isSuccessFlashKey(String key) {
		if (key == null) {
			return false;
		}
		return "statusMessage".equals(key)
				|| "statusUpdateMessage".equals(key)
				|| key.endsWith("StatusMessage");
	}

}
