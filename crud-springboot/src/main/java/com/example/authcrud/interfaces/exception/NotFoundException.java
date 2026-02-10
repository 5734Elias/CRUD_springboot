package com.example.authcrud.interfaces.exception;

/** 404 - Recurso não encontrado */
public class NotFoundException extends RuntimeException {
    public NotFoundException(String message) { super(message); }
}
