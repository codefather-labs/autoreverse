package com.autoreverse.hellocalc;

public class BehaviorSuite {
    public static String runAll() {
        CalcEngine engine = new CalcEngine();
        StringBuilder sb = new StringBuilder();
        sb.append("add=").append(engine.evaluate(12.5, Operation.ADD, 7.25).getValue()).append('\n');
        sb.append("sub=").append(engine.evaluate(100.0, Operation.SUB, 37.5).getValue()).append('\n');
        sb.append("mul=").append(engine.evaluate(6.0, Operation.MUL, 7.0).getValue()).append('\n');
        sb.append("div=").append(engine.evaluate(81.0, Operation.DIV, 9.0).getValue()).append('\n');
        sb.append("mod=").append(engine.evaluate(17.0, Operation.MOD, 5.0).getValue()).append('\n');
        CalcEngine.EvalResult<Double> divErr = engine.evaluate(5.0, Operation.DIV, 0.0);
        sb.append("divZeroOk=").append(divErr.isOk()).append(",err=").append(divErr.getError()).append('\n');
        sb.append("acc=").append(CalcEngine.formatNumber(engine.getAccumulator())).append('\n');
        sb.append("historySize=").append(engine.getHistory().size()).append('\n');
        for (String h : engine.getHistory()) {
            sb.append("h:").append(h).append('\n');
        }
        return sb.toString();
    }

    public static void main(String[] args) {
        System.out.print(runAll());
    }
}
