package com.autoreverse.obfsim;

public class BehaviorSuite {
    public static String runAll() {
        a inv1 = new a("INV-001", 1000);
        a inv2 = new a("INV-002", 250);
        StringBuilder sb = new StringBuilder();
        sb.append(inv1.b(20)).append('\n');
        sb.append(inv2.b(8)).append('\n');
        try {
            inv1.a(-5);
            sb.append("neg=NONE\n");
        } catch (IllegalArgumentException ex) {
            sb.append("negErr=").append(ex.getMessage()).append('\n');
        }
        return sb.toString();
    }

    public static void main(String[] args) {
        System.out.print(runAll());
    }
}
