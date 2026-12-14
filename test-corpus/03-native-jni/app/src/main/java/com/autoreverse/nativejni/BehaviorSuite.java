package com.autoreverse.nativejni;

public class BehaviorSuite {
    public static String runAll() {
        StringBuilder sb = new StringBuilder();
        sb.append("s1=").append(NativeBridge.summarize(10, 20, 30)).append('\n');
        sb.append("s2=").append(NativeBridge.summarize(1, 2, 3)).append('\n');
        sb.append("t1=").append(NativeBridge.transformValue(8, 5)).append('\n');
        sb.append("t2=").append(NativeBridge.transformValue(9, 5)).append('\n');
        sb.append("t3=").append(NativeBridge.transformValue(9, -2)).append('\n');
        return sb.toString();
    }

    public static void main(String[] args) {
        System.out.print(runAll());
    }
}
