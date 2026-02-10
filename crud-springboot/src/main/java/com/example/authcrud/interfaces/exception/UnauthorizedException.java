package com.example.authcrud.interfaces.exception;

/** 401 - Não autorizado */
public class UnauthorizedException extends RuntimeException {
    public UnauthorizedException(String message) { super(message); }
}
