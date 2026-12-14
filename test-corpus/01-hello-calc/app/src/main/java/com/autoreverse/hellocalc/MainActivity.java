package com.autoreverse.hellocalc;

import android.app.Activity;
import android.os.Bundle;
import android.view.View;
import android.widget.Button;
import android.widget.TextView;

public class MainActivity extends Activity {
    private final CalcEngine engine = new CalcEngine();

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        setContentView(R.layout.activity_main);
        final TextView tvResult = (TextView) findViewById(R.id.tv_result);
        Button btnCompute = (Button) findViewById(R.id.btn_compute);
        tvResult.setText(getString(R.string.app_name));
        btnCompute.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                CalcEngine.EvalResult<Double> res = engine.evaluate(42.0, Operation.MUL, 2.5);
                if (res.isOk()) {
                    tvResult.setText(CalcEngine.formatNumber(res.getValue().doubleValue()));
                } else {
                    tvResult.setText(getString(R.string.error_div_zero));
                }
            }
        });
    }
}
