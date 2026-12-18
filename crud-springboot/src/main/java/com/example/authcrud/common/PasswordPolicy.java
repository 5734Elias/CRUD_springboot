package com.example.authcrud.common;

import com.example.authcrud.exception.BadRequestException;

import java.nio.charset.StandardCharsets;

public final class PasswordPolicy {

    public static final int MAX_BCRYPT_UTF8_BYTES = 72;

    private PasswordPolicy() {}

    public static void validateUtf8Length(String password) {
        if (password == null) {
            return;
        }
        if (password.getBytes(StandardCharsets.UTF_8).length > MAX_BCRYPT_UTF8_BYTES) {
            throw new BadRequestException("Senha excede o limite máximo de 72 bytes UTF-8");
        }
    }

    public static String normalizeName(String name) {
        if (name == null) {
            return null;
        }
        return name.trim().replaceAll("\\s+", " ");
    }
}
