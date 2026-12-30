package com.yigitucun.warden.api.web;

import com.yigitucun.warden.accesscontrol.application.SignupAccessDecision;
import com.yigitucun.warden.accesscontrol.application.SignupBlockedException;
import com.yigitucun.warden.organization.application.OrganizationAccessDeniedException;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

class AdminApiExceptionHandlerTest {

	private MockMvc mockMvc;

	@BeforeEach
	void setUp() {
		this.mockMvc = MockMvcBuilders.standaloneSetup(new ThrowingController())
				.setControllerAdvice(new AdminApiExceptionHandler())
				.build();
	}

	@Test
	void signupBlockedReturnsForbiddenProblemDetail() throws Exception {
		this.mockMvc.perform(get("/api/v1/test/signup-blocked"))
				.andExpect(status().isForbidden())
				.andExpect(content().contentTypeCompatibleWith(MediaType.APPLICATION_PROBLEM_JSON))
				.andExpect(jsonPath("$.title").value("Forbidden"))
				.andExpect(jsonPath("$.status").value(403))
				.andExpect(jsonPath("$.detail").value("This email address or domain is blocked in this realm"))
				.andExpect(jsonPath("$.instance").value("/api/v1/test/signup-blocked"));
	}

	@Test
	void signupBlockedWithoutMessageUsesFallbackDetail() throws Exception {
		this.mockMvc.perform(get("/api/v1/test/signup-blocked-blank"))
				.andExpect(status().isForbidden())
				.andExpect(content().contentTypeCompatibleWith(MediaType.APPLICATION_PROBLEM_JSON))
				.andExpect(jsonPath("$.title").value("Forbidden"))
				.andExpect(jsonPath("$.status").value(403))
				.andExpect(jsonPath("$.detail").value("Signup is blocked for this email address or domain."))
				.andExpect(jsonPath("$.instance").value("/api/v1/test/signup-blocked-blank"));
	}

	@Test
	void organizationAccessDeniedReturnsForbiddenProblemDetail() throws Exception {
		this.mockMvc.perform(get("/api/v1/test/org-denied"))
				.andExpect(status().isForbidden())
				.andExpect(content().contentTypeCompatibleWith(MediaType.APPLICATION_PROBLEM_JSON))
				.andExpect(jsonPath("$.title").value("Forbidden"))
				.andExpect(jsonPath("$.status").value(403))
				.andExpect(jsonPath("$.detail").value("Organization access denied."))
				.andExpect(jsonPath("$.instance").value("/api/v1/test/org-denied"));
	}

	@RestController
	@RequestMapping("/api/v1/test")
	private static final class ThrowingController {

		@GetMapping("/signup-blocked")
		void signupBlocked() {
			throw new SignupBlockedException(
					SignupAccessDecision.BLOCKED_IDENTIFIER,
					"This email address or domain is blocked in this realm"
			);
		}

		@GetMapping("/signup-blocked-blank")
		void signupBlockedBlank() {
			throw new SignupBlockedException(SignupAccessDecision.BLOCKED_IDENTIFIER, " ");
		}

		@GetMapping("/org-denied")
		void orgDenied() {
			throw new OrganizationAccessDeniedException("Organization access denied.");
		}

	}

}
