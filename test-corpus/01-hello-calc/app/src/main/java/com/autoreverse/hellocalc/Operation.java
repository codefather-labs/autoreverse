package com.autoreverse.hellocalc;

public enum Operation {
    ADD("+"),
    SUB("-"),
    MUL("*"),
    DIV("/"),
    MOD("%");

    private final String symbol;

    Operation(String symbol) {
        this.symbol = symbol;
    }

    public String getSymbol() {
        return symbol;
    }

    public double apply(double left, double right) {
        switch (this) {
            case ADD:
                return left + right;
            case SUB:
                return left - right;
            case MUL:
                return left * right;
            case DIV:
                if (right == 0.0) {
                    throw new ArithmeticException("Division by zero");
                }
                return left / right;
            case MOD:
                if (right == 0.0) {
                    throw new ArithmeticException("Modulo by zero");
                }
                return left % right;
            default:
                throw new IllegalStateException("Unsupported op: " + this);
        }
    }
}
