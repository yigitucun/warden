@org.springframework.modulith.ApplicationModule(allowedDependencies = {
		"cache :: application",
		"credential :: application",
		"outbound",
		"realm :: *"
})
package com.yigitucun.warden.client;
