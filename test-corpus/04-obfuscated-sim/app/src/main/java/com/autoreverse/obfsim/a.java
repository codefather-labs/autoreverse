package com.autoreverse.obfsim;

public class a {
    private final int b;
    private final String c;

    public a(String p1, int p2) {
        this.c = p1;
        this.b = p2;
    }

    public int a(int p1) {
        if (p1 < 0) {
            throw new IllegalArgumentException("Tax rate cannot be negative");
        }
        int v1 = (this.b * p1) / 100;
        return this.b + v1;
    }

    public String b(int p1) {
        int v1 = a(p1);
        return "Invoice[" + this.c + "] subtotal=" + this.b + " totalWithTax=" + v1;
    }
}
