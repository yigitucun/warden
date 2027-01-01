package com.yigitucun.warden;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.context.annotation.ImportRuntimeHints;

@SpringBootApplication
@ImportRuntimeHints(WardenRuntimeHints.class)
public class WardenApplication {

	public static void main(String[] args) {
		SpringApplication.run(WardenApplication.class, args);
	}

}
