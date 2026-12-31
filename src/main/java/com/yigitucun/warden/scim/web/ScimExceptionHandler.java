package com.yigitucun.warden.scim.web;

import com.yigitucun.warden.group.application.GroupAlreadyExistsException;
import com.yigitucun.warden.group.application.GroupNotFoundException;
import com.yigitucun.warden.organization.application.OrganizationNotFoundException;
import com.yigitucun.warden.realm.application.RealmNotFoundException;
import com.yigitucun.warden.scim.domain.ScimErrorType;
import com.yigitucun.warden.scim.domain.ScimException;
import com.yigitucun.warden.scim.web.ScimDtos.ScimErrorResponse;
import com.yigitucun.warden.user.application.UserAlreadyExistsException;
import com.yigitucun.warden.user.application.UserNotFoundException;
import jakarta.servlet.http.HttpServletRequest;
import org.jspecify.annotations.Nullable;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.dao.DuplicateKeyException;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.http.converter.HttpMessageNotReadableException;
import org.springframework.web.HttpMediaTypeNotSupportedException;
import org.springframework.web.HttpRequestMethodNotSupportedException;
import org.springframework.web.bind.MissingServletRequestParameterException;
import org.springframework.web.bind.ServletRequestBindingException;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.RestControllerAdvice;
import org.springframework.web.method.annotation.MethodArgumentTypeMismatchException;
import org.springframework.web.servlet.resource.NoResourceFoundException;

@RestControllerAdvice(basePackages = "com.yigitucun.warden.scim.web")
public class ScimExceptionHandler {

	private static final Logger log = LoggerFactory.getLogger(ScimExceptionHandler.class);

	@ExceptionHandler(ScimException.class)
	public ResponseEntity<ScimErrorResponse> handleScimException(ScimException ex) {
		return scimError(ex.httpStatus(), ex.scimType(), safeDetail(ex.detail(), "SCIM request failed."));
	}

	@ExceptionHandler(HttpMessageNotReadableException.class)
	public ResponseEntity<ScimErrorResponse> handleUnreadableBody(HttpMessageNotReadableException ex) {
		return scimError(HttpStatus.BAD_REQUEST.value(), ScimErrorType.INVALID_SYNTAX, "Malformed JSON request payload.");
	}

	@ExceptionHandler({
			MethodArgumentTypeMismatchException.class,
			MissingServletRequestParameterException.class,
			ServletRequestBindingException.class
	})
	public ResponseEntity<ScimErrorResponse> handleRequestBinding(Exception ex) {
		return scimError(HttpStatus.BAD_REQUEST.value(), ScimErrorType.INVALID_VALUE, "Invalid SCIM query parameter.");
	}

	@ExceptionHandler(IllegalArgumentException.class)
	public ResponseEntity<ScimErrorResponse> handleIllegalArgument(IllegalArgumentException ex) {
		return scimError(
				HttpStatus.BAD_REQUEST.value(),
				ScimErrorType.INVALID_VALUE,
				safeDetail(ex.getMessage(), "Invalid SCIM request value.")
		);
	}

	@ExceptionHandler({
			UserNotFoundException.class,
			GroupNotFoundException.class,
			OrganizationNotFoundException.class,
			RealmNotFoundException.class,
			NoResourceFoundException.class
	})
	public ResponseEntity<ScimErrorResponse> handleNotFound(Exception ex) {
		return scimError(
				HttpStatus.NOT_FOUND.value(),
				null,
				safeDetail(ex.getMessage(), "Requested SCIM resource was not found.")
		);
	}

	@ExceptionHandler({
			UserAlreadyExistsException.class,
			GroupAlreadyExistsException.class,
			DuplicateKeyException.class
	})
	public ResponseEntity<ScimErrorResponse> handleUniquenessConflict(Exception ex) {
		String detail;
		if (ex instanceof UserAlreadyExistsException || ex instanceof GroupAlreadyExistsException) {
			detail = safeDetail(ex.getMessage(), "A resource with the same unique attribute already exists.");
		}
		else {
			detail = "A resource with the same unique attribute already exists.";
		}
		return scimError(HttpStatus.CONFLICT.value(), ScimErrorType.UNIQUENESS, detail);
	}

	@ExceptionHandler(HttpMediaTypeNotSupportedException.class)
	public ResponseEntity<ScimErrorResponse> handleUnsupportedMediaType(HttpMediaTypeNotSupportedException ex) {
		return scimError(
				HttpStatus.UNSUPPORTED_MEDIA_TYPE.value(),
				ScimErrorType.INVALID_SYNTAX,
				"Unsupported Content-Type. Use 'application/scim+json' or 'application/json'."
		);
	}

	@ExceptionHandler(HttpRequestMethodNotSupportedException.class)
	public ResponseEntity<ScimErrorResponse> handleMethodNotAllowed(HttpRequestMethodNotSupportedException ex) {
		return scimError(
				HttpStatus.METHOD_NOT_ALLOWED.value(),
				null,
				"HTTP method is not supported for this SCIM endpoint."
		);
	}

	@ExceptionHandler(Exception.class)
	public ResponseEntity<ScimErrorResponse> handleUnexpected(Exception ex, HttpServletRequest request) {
		log.error("Unhandled exception in SCIM 2.0 API for {} {}", request.getMethod(), request.getRequestURI(), ex);
		return scimError(
				HttpStatus.INTERNAL_SERVER_ERROR.value(),
				null,
				"An unexpected internal error occurred."
		);
	}

	private static ResponseEntity<ScimErrorResponse> scimError(
			int status,
			@Nullable ScimErrorType scimType,
			String detail
	) {
		ResponseEntity.BodyBuilder builder = ResponseEntity.status(status)
				.contentType(ScimDtos.SCIM_MEDIA_TYPE);
		if (status == HttpStatus.UNAUTHORIZED.value()) {
			builder.header(HttpHeaders.WWW_AUTHENTICATE, "Bearer realm=\"warden-scim\"");
		}
		return builder.body(ScimErrorResponse.of(status, scimType, detail));
	}

	private static String safeDetail(@Nullable String message, String fallback) {
		if (message == null || message.isBlank()) {
			return fallback;
		}
		return message.trim();
	}

}
