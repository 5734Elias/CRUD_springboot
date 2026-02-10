package com.example.authcrud.interfaces.exception;

/** 400 - Requisição inválida */
public class BadRequestException extends RuntimeException {
    public BadRequestException(String message) { super(message); }
}
