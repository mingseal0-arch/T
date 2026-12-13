package dev.lingcore.orbsi;

import android.app.Activity;
import android.content.Intent;
import android.net.VpnService;
import android.os.Bundle;

public final class VpnPermission extends Activity {
    @Override public void onCreate(Bundle state) {
        super.onCreate(state);
        if (state != null) return;
        Intent consent = VpnService.prepare(this);
        if (consent == null) finishRequest(true);
        else startActivityForResult(consent, 1);
    }

    @Override protected void onActivityResult(int request, int result, Intent data) {
        super.onActivityResult(request, result, data);
        if (request == 1) finishRequest(result == RESULT_OK);
    }

    private void finishRequest(boolean granted) {
        OrbsiVpn.authorized(this, getIntent().getIntExtra("session", 0), granted);
        finish();
    }
}
