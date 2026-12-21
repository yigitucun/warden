package com.yigitucun.warden.web;

import jakarta.servlet.RequestDispatcher;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.boot.webmvc.error.ErrorController;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.ResponseBody;
import tools.jackson.databind.json.JsonMapper;
import tools.jackson.databind.node.ObjectNode;

@Controller
@RequestMapping("${server.error.path:${error.path:/error}}")
public class WardenErrorController implements ErrorController {

	private final WardenLocalizer localizer;
	private final JsonMapper jsonMapper = JsonMapper.builder().build();

	public WardenErrorController(WardenLocalizer localizer) {
		this.localizer = localizer;
	}

	@RequestMapping(produces = MediaType.TEXT_HTML_VALUE)
	public String handleHtmlError(
			HttpServletRequest request,
			HttpServletResponse response,
			Model model
	) {
		HttpStatus status = resolveStatus(request);
		response.setStatus(status.value());

		String keyPrefix = resolveMessagePrefix(status);
		String descriptionKey = status == HttpStatus.TOO_MANY_REQUESTS
				? keyPrefix + ".message"
				: keyPrefix + ".description";
		model.addAttribute("statusCode", status.value());
		model.addAttribute("errorTitle", this.localizer.text(keyPrefix + ".title"));
		model.addAttribute("errorDescription", this.localizer.text(descriptionKey));
		return "pages/error";
	}

	@RequestMapping
	@ResponseBody
	public ResponseEntity<String> handleJsonError(HttpServletRequest request) {
		HttpStatus status = resolveStatus(request);
		ObjectNode body = this.jsonMapper.createObjectNode();
		body.put("status", status.value());
		body.put("error", status.getReasonPhrase());
		return ResponseEntity.status(status)
				.contentType(MediaType.APPLICATION_JSON)
				.body(this.jsonMapper.writeValueAsString(body));
	}

	private static HttpStatus resolveStatus(HttpServletRequest request) {
		Object statusAttr = request.getAttribute(RequestDispatcher.ERROR_STATUS_CODE);
		if (statusAttr instanceof Integer code) {
			HttpStatus resolved = HttpStatus.resolve(code);
			if (resolved != null) {
				return resolved;
			}
		}
		else if (statusAttr != null) {
			try {
				HttpStatus resolved = HttpStatus.resolve(Integer.parseInt(statusAttr.toString()));
				if (resolved != null) {
					return resolved;
				}
			}
			catch (NumberFormatException ignored) {
				// Fall back to 500
			}
		}
		return HttpStatus.INTERNAL_SERVER_ERROR;
	}

	private static String resolveMessagePrefix(HttpStatus status) {
		return switch (status.value()) {
			case 400 -> "error.400";
			case 401 -> "error.401";
			case 403 -> "error.403";
			case 404 -> "error.404";
			case 429 -> "error.429";
			default -> "error.500";
		};
	}

}
