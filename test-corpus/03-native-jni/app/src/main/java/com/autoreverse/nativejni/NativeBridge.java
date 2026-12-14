package com.autoreverse.nativejni;

public class NativeBridge {
    static {
        System.loadLibrary("nativecalc");
    }

    public static native int computeChecksum(int a, int b, int c);

    public static native int transformValue(int input, int factor);

    public static String summarize(int a, int b, int c) {
        int sum = computeChecksum(a, b, c);
        int txEven = transformValue(10, 3);
        int txOdd = transformValue(11, 3);
        int txNeg = transformValue(5, 0);
        return "checksum=" + sum + ",even=" + txEven + ",odd=" + txOdd + ",neg=" + txNeg;
    }
}
