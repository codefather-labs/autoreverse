package com.autoreverse.hellocalc;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

public class CalcEngine {
    public static final class EvalResult<T> {
        private final boolean ok;
        private final T value;
        private final String error;

        private EvalResult(boolean ok, T value, String error) {
            this.ok = ok;
            this.value = value;
            this.error = error;
        }

        public static <T> EvalResult<T> success(T value) {
            return new EvalResult<T>(true, value, null);
        }

        public static <T> EvalResult<T> failure(String error) {
            return new EvalResult<T>(false, null, error);
        }

        public boolean isOk() {
            return ok;
        }

        public T getValue() {
            return value;
        }

        public String getError() {
            return error;
        }
    }

    private final List<String> history = new ArrayList<String>();
    private double accumulator = 0.0;

    public EvalResult<Double> evaluate(double a, Operation op, double b) {
        try {
            double result = op.apply(a, b);
            accumulator = result;
            history.add(a + " " + op.getSymbol() + " " + b + " = " + formatNumber(result));
            return EvalResult.success(Double.valueOf(result));
        } catch (ArithmeticException ex) {
            history.add("ERR:" + ex.getMessage());
            return EvalResult.failure(ex.getMessage());
        }
    }

    public double getAccumulator() {
        return accumulator;
    }

    public List<String> getHistory() {
        return Collections.unmodifiableList(history);
    }

    public static String formatNumber(double value) {
        long rounded = Math.round(value * 10000.0);
        return String.valueOf(rounded / 10000.0);
    }
}
