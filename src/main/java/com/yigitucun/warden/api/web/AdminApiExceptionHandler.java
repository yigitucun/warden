package com.yigitucun.warden.api.web;

import java.net.URI;

import com.yigitucun.warden.accesscontrol.application.AccessRuleConflictException;
import com.yigitucun.warden.accesscontrol.application.AccessRuleNotFoundException;
import com.yigitucun.warden.accesscontrol.application.SignupBlockedException;
import com.yigitucun.warden.accesscontrol.application.WaitlistConflictException;
import com.yigitucun.warden.accesscontrol.application.WaitlistNotFoundException;
import com.yigitucun.warden.client.application.ClaimTemplateValidationException;
import com.yigitucun.warden.client.application.ClientConnectionValidationException;
import com.yigitucun.warden.client.application.OAuth2ClientAlreadyExistsException;
import com.yigitucun.warden.client.application.OAuth2ClientNotFoundException;
import com.yigitucun.warden.credential.application.PasswordHashingOverloadedException;
import com.yigitucun.warden.delegatedadmin.application.DelegatedAdminConflictException;
import com.yigitucun.warden.delegatedadmin.application.DelegatedAdminNotFoundException;
import com.yigitucun.warden.delegatedadmin.application.DelegatedAdminValidationException;
import com.yigitucun.warden.email.application.EmailDeliveryException;
import com.yigitucun.warden.group.application.GroupAlreadyExistsException;
import com.yigitucun.warden.group.application.GroupNotFoundException;
import com.yigitucun.warden.idp.application.FederatedIdentityConflictException;
import com.yigitucun.warden.idp.application.FederatedIdentityNotFoundException;
import com.yigitucun.warden.idp.application.IdentityProviderAlreadyExistsException;
import com.yigitucun.warden.idp.application.IdentityProviderNotFoundException;
import com.yigitucun.warden.idp.application.LastAuthMethodException;
import com.yigitucun.warden.invitation.application.InvalidInvitationTokenException;
import com.yigitucun.warden.invitation.application.InvitationResendCooldownException;
import com.yigitucun.warden.invitation.application.UserInvitationConflictException;
import com.yigitucun.warden.invitation.application.UserInvitationNotFoundException;
import com.yigitucun.warden.jwk.application.JwkKeyNotFoundException;
import com.yigitucun.warden.organization.application.OrganizationAccessDeniedException;
import com.yigitucun.warden.organization.application.OrganizationAlreadyExistsException;
import com.yigitucun.warden.organization.application.OrganizationDomainConflictException;
import com.yigitucun.warden.organization.application.OrganizationDomainNotFoundException;
import com.yigitucun.warden.organization.application.OrganizationNotFoundException;
import com.yigitucun.warden.organization.application.OrganizationRoleAlreadyExistsException;
import com.yigitucun.warden.organization.application.OrganizationRoleNotFoundException;
import com.yigitucun.warden.organization.application.OrganizationValidationException;
import com.yigitucun.warden.permission.application.PermissionAlreadyExistsException;
import com.yigitucun.warden.permission.application.PermissionNotFoundException;
import com.yigitucun.warden.realm.application.RealmAlreadyExistsException;
import com.yigitucun.warden.realmconfig.application.RealmConfigException;
import com.yigitucun.warden.realmconfig.application.RealmStatusChangeForbiddenException;
import com.yigitucun.warden.realm.application.RealmNotFoundException;
import com.yigitucun.warden.resourceserver.application.ResourceServerAlreadyExistsException;
import com.yigitucun.warden.resourceserver.application.ResourceServerNotFoundException;
import com.yigitucun.warden.resourceserver.application.ResourceServerScopeAlreadyExistsException;
import com.yigitucun.warden.resourceserver.application.ResourceServerScopeNotFoundException;
import com.yigitucun.warden.role.application.RoleAlreadyExistsException;
import com.yigitucun.warden.role.application.RoleNotFoundException;
import com.yigitucun.warden.role.application.SystemRoleProtectedException;
import com.yigitucun.warden.scim.application.ScimTokenConflictException;
import com.yigitucun.warden.scim.application.ScimTokenNotFoundException;
import com.yigitucun.warden.session.application.UserSessionNotFoundException;
import com.yigitucun.warden.user.application.UserAlreadyExistsException;
import com.yigitucun.warden.user.application.UserMetadataValidationException;
import com.yigitucun.warden.user.application.UserNotFoundException;
import com.yigitucun.warden.userimport.application.BulkUserImportPayloadTooLargeException;
import com.yigitucun.warden.userimport.application.BulkUserImportValidationException;
import com.yigitucun.warden.webhook.application.WebhookNotFoundException;
import com.yigitucun.warden.webhook.application.WebhookValidationException;
import jakarta.servlet.http.HttpServletRequest;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.dao.DuplicateKeyException;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ProblemDetail;
import org.springframework.http.ResponseEntity;
import org.springframework.http.converter.HttpMessageNotReadableException;
import org.springframework.validation.FieldError;
import org.springframework.web.HttpMediaTypeNotSupportedException;
import org.springframework.web.HttpRequestMethodNotSupportedException;
import org.springframework.web.bind.MethodArgumentNotValidException;
import org.springframework.web.bind.MissingServletRequestParameterException;
import org.springframework.web.bind.ServletRequestBindingException;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.RestControllerAdvice;
import org.springframework.web.method.annotation.MethodArgumentTypeMismatchException;
import org.springframework.web.servlet.resource.NoResourceFoundException;

@RestControllerAdvice(basePackages = "com.yigitucun.warden.api.web")
public class AdminApiExceptionHandler {

	private static final Logger log = LoggerFactory.getLogger(AdminApiExceptionHandler.class);

	@ExceptionHandler(HttpMessageNotReadableException.class)
	public ResponseEntity<ProblemDetail> handleUnreadableMessage(
			HttpMessageNotReadableException ex,
			HttpServletRequest request
	) {
		return problem(HttpStatus.BAD_REQUEST, "Bad Request", "Malformed JSON request payload.", request);
	}

	@ExceptionHandler(MethodArgumentNotValidException.class)
	public ResponseEntity<ProblemDetail> handleValidation(
			MethodArgumentNotValidException ex,
			HttpServletRequest request
	) {
		FieldError firstError = ex.getBindingResult().getFieldErrors().stream().findFirst().orElse(null);
		String detail = firstError != null
				? "Invalid value for field '" + firstError.getField() + "': " + firstError.getDefaultMessage()
				: "Request validation failed.";
		return problem(HttpStatus.BAD_REQUEST, "Bad Request", detail, request);
	}

	@ExceptionHandler({
			MethodArgumentTypeMismatchException.class,
			MissingServletRequestParameterException.class,
			ServletRequestBindingException.class
	})
	public ResponseEntity<ProblemDetail> handleRequestBinding(Exception ex, HttpServletRequest request) {
		return problem(HttpStatus.BAD_REQUEST, "Bad Request", "Invalid request parameter.", request);
	}

	@ExceptionHandler(BulkUserImportPayloadTooLargeException.class)
	public ResponseEntity<ProblemDetail> handlePayloadTooLarge(
			BulkUserImportPayloadTooLargeException ex,
			HttpServletRequest request
	) {
		String detail = safeDetail(ex.getMessage(), "Import payload exceeds maximum allowed size.");
		return problem(HttpStatus.CONTENT_TOO_LARGE, "Content Too Large", detail, request);
	}

	@ExceptionHandler({
			ClientConnectionValidationException.class,
			OrganizationValidationException.class,
			UserMetadataValidationException.class,
			ClaimTemplateValidationException.class,
			DelegatedAdminValidationException.class,
			LastAuthMethodException.class,
			BulkUserImportValidationException.class
	})
	public ResponseEntity<ProblemDetail> handleClientConnectionValidation(
			RuntimeException ex,
			HttpServletRequest request
	) {
		String detail = safeDetail(ex.getMessage(), "Invalid request configuration.");
		return problem(HttpStatus.UNPROCESSABLE_CONTENT, "Unprocessable Content", detail, request);
	}

	@ExceptionHandler(OrganizationAccessDeniedException.class)
	public ResponseEntity<ProblemDetail> handleOrganizationAccessDenied(
			OrganizationAccessDeniedException ex,
			HttpServletRequest request
	) {
		String detail = safeDetail(ex.getMessage(), "Access to the requested organization is denied.");
		return problem(HttpStatus.FORBIDDEN, "Forbidden", detail, request);
	}

	@ExceptionHandler(SignupBlockedException.class)
	public ResponseEntity<ProblemDetail> handleSignupBlocked(
			SignupBlockedException ex,
			HttpServletRequest request
	) {
		String detail = safeDetail(ex.getMessage(), "Signup is blocked for this email address or domain.");
		return problem(HttpStatus.FORBIDDEN, "Forbidden", detail, request);
	}

	@ExceptionHandler(RealmStatusChangeForbiddenException.class)
	public ResponseEntity<ProblemDetail> handleRealmStatusChangeForbidden(
			RealmStatusChangeForbiddenException ex,
			HttpServletRequest request
	) {
		String detail = safeDetail(ex.getMessage(), "Changing realm status requires master realm privileges.");
		return problem(HttpStatus.FORBIDDEN, "Forbidden", detail, request);
	}

	@ExceptionHandler({
			IllegalArgumentException.class,
			RealmConfigException.class,
			WebhookValidationException.class,
			InvalidInvitationTokenException.class
	})
	public ResponseEntity<ProblemDetail> handleIllegalArgument(
			RuntimeException ex,
			HttpServletRequest request
	) {
		String detail = safeDetail(ex.getMessage(), "Invalid request.");
		return problem(HttpStatus.BAD_REQUEST, "Bad Request", detail, request);
	}

	@ExceptionHandler({
			RealmNotFoundException.class,
			RoleNotFoundException.class,
			PermissionNotFoundException.class,
			GroupNotFoundException.class,
			OAuth2ClientNotFoundException.class,
			UserNotFoundException.class,
			UserSessionNotFoundException.class,
			IdentityProviderNotFoundException.class,
			FederatedIdentityNotFoundException.class,
			WebhookNotFoundException.class,
			JwkKeyNotFoundException.class,
			ResourceServerNotFoundException.class,
			ResourceServerScopeNotFoundException.class,
			UserInvitationNotFoundException.class,
			OrganizationNotFoundException.class,
			OrganizationRoleNotFoundException.class,
			OrganizationDomainNotFoundException.class,
			WaitlistNotFoundException.class,
			AccessRuleNotFoundException.class,
			DelegatedAdminNotFoundException.class,
			ScimTokenNotFoundException.class
	})
	public ResponseEntity<ProblemDetail> handleNotFound(RuntimeException ex, HttpServletRequest request) {
		String detail = safeDetail(ex.getMessage(), "Requested resource was not found.");
		return problem(HttpStatus.NOT_FOUND, "Not Found", detail, request);
	}

	@ExceptionHandler(NoResourceFoundException.class)
	public ResponseEntity<ProblemDetail> handleNoResourceFound(
			NoResourceFoundException ex,
			HttpServletRequest request
	) {
		return problem(HttpStatus.NOT_FOUND, "Not Found", "Requested resource was not found.", request);
	}

	@ExceptionHandler({
			RealmAlreadyExistsException.class,
			RoleAlreadyExistsException.class,
			PermissionAlreadyExistsException.class,
			GroupAlreadyExistsException.class,
			OAuth2ClientAlreadyExistsException.class,
			UserAlreadyExistsException.class,
			IdentityProviderAlreadyExistsException.class,
			FederatedIdentityConflictException.class,
			ResourceServerAlreadyExistsException.class,
			ResourceServerScopeAlreadyExistsException.class,
			UserInvitationConflictException.class,
			OrganizationAlreadyExistsException.class,
			OrganizationRoleAlreadyExistsException.class,
			OrganizationDomainConflictException.class,
			WaitlistConflictException.class,
			AccessRuleConflictException.class,
			SystemRoleProtectedException.class,
			DelegatedAdminConflictException.class,
			ScimTokenConflictException.class,
			IllegalStateException.class
	})
	public ResponseEntity<ProblemDetail> handleConflict(RuntimeException ex, HttpServletRequest request) {
		String detail = safeDetail(ex.getMessage(), "Request conflicts with current resource state.");
		return problem(HttpStatus.CONFLICT, "Conflict", detail, request);
	}

	@ExceptionHandler(DuplicateKeyException.class)
	public ResponseEntity<ProblemDetail> handleDuplicateKey(DuplicateKeyException ex, HttpServletRequest request) {
		return problem(HttpStatus.CONFLICT, "Conflict", "A resource with the same identifier already exists.", request);
	}

	@ExceptionHandler(DataIntegrityViolationException.class)
	public ResponseEntity<ProblemDetail> handleDataIntegrityViolation(
			DataIntegrityViolationException ex,
			HttpServletRequest request
	) {
		return problem(HttpStatus.CONFLICT, "Conflict", "Operation conflicts with existing dependent resources.", request);
	}

	@ExceptionHandler(HttpRequestMethodNotSupportedException.class)
	public ResponseEntity<ProblemDetail> handleMethodNotAllowed(
			HttpRequestMethodNotSupportedException ex,
			HttpServletRequest request
	) {
		return problem(HttpStatus.METHOD_NOT_ALLOWED, "Method Not Allowed", "HTTP method is not supported for this endpoint.", request);
	}

	@ExceptionHandler(HttpMediaTypeNotSupportedException.class)
	public ResponseEntity<ProblemDetail> handleUnsupportedMediaType(
			HttpMediaTypeNotSupportedException ex,
			HttpServletRequest request
	) {
		return problem(HttpStatus.UNSUPPORTED_MEDIA_TYPE, "Unsupported Media Type", "Unsupported Content-Type for this endpoint.", request);
	}

	@ExceptionHandler(InvitationResendCooldownException.class)
	public ResponseEntity<ProblemDetail> handleInvitationResendCooldown(
			InvitationResendCooldownException ex,
			HttpServletRequest request
	) {
		ProblemDetail problem = ProblemDetail.forStatusAndDetail(
				HttpStatus.TOO_MANY_REQUESTS,
				safeDetail(ex.getMessage(), "Please wait before resending this invitation.")
		);
		problem.setTitle("Too Many Requests");
		problem.setInstance(URI.create(request.getRequestURI()));
		return ResponseEntity.status(HttpStatus.TOO_MANY_REQUESTS)
				.header(HttpHeaders.RETRY_AFTER, Long.toString(Math.max(1L, ex.getRetryAfterSeconds())))
				.contentType(MediaType.APPLICATION_PROBLEM_JSON)
				.body(problem);
	}

	@ExceptionHandler(EmailDeliveryException.class)
	public ResponseEntity<ProblemDetail> handleEmailDelivery(
			EmailDeliveryException ex,
			HttpServletRequest request
	) {
		String detail = safeDetail(ex.getMessage(), "Email delivery failed or email provider is not enabled.");
		return problem(HttpStatus.SERVICE_UNAVAILABLE, "Service Unavailable", detail, request);
	}

	@ExceptionHandler(PasswordHashingOverloadedException.class)
	public ResponseEntity<ProblemDetail> handlePasswordHashingOverloaded(
			PasswordHashingOverloadedException ex,
			HttpServletRequest request
	) {
		ProblemDetail problem = ProblemDetail.forStatusAndDetail(
				HttpStatus.SERVICE_UNAVAILABLE,
				"Authentication service is temporarily overloaded. Please try again shortly."
		);
		problem.setTitle("Service Unavailable");
		problem.setInstance(URI.create(request.getRequestURI()));
		return ResponseEntity.status(HttpStatus.SERVICE_UNAVAILABLE)
				.header(HttpHeaders.RETRY_AFTER, Long.toString(Math.max(1L, ex.getRetryAfterSeconds())))
				.contentType(MediaType.APPLICATION_PROBLEM_JSON)
				.body(problem);
	}

	@ExceptionHandler(Exception.class)
	public ResponseEntity<ProblemDetail> handleUnexpected(Exception ex, HttpServletRequest request) {
		log.error("Unhandled exception in Admin REST API for {} {}", request.getMethod(), request.getRequestURI(), ex);
		return problem(HttpStatus.INTERNAL_SERVER_ERROR, "Internal Server Error", "An unexpected error occurred.", request);
	}

	private static ResponseEntity<ProblemDetail> problem(
			HttpStatus status,
			String title,
			String detail,
			HttpServletRequest request
	) {
		ProblemDetail problem = ProblemDetail.forStatusAndDetail(status, detail);
		problem.setTitle(title);
		problem.setInstance(URI.create(request.getRequestURI()));
		return ResponseEntity.status(status)
				.contentType(MediaType.APPLICATION_PROBLEM_JSON)
				.body(problem);
	}

	private static String safeDetail(String message, String fallback) {
		if (message == null || message.isBlank()) {
			return fallback;
		}
		return message.trim();
	}

}
