package net.pp3345.ykdroid;

import java.io.IOException;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.Executor;
import java.util.concurrent.atomic.AtomicLong;
import net.pp3345.ykdroid.fido.PasskeyCredential;
import net.pp3345.ykdroid.fido.PasskeyVault;

/** Reads on the vault worker and delivers only the newest request's display metadata. */
final class PasskeyListLoader {
    static final class Row {
        final String website, account;
        final byte[] credentialId;
        final long createdAt, lastUsedAt;
        final boolean deviceBound;
        Row(String website,String account,byte[] credentialId,long createdAt,long lastUsedAt,boolean deviceBound) {
            this.website=website; this.account=account; this.credentialId=credentialId.clone();
            this.createdAt=createdAt; this.lastUsedAt=lastUsedAt;
            this.deviceBound=deviceBound;
        }
    }
    interface Listener {
        void loaded(List<Row> rows);
        void failed();
    }
    private final PasskeyVault vault;
    private final Executor worker, ui;
    private final AtomicLong requests=new AtomicLong();
    PasskeyListLoader(PasskeyVault vault,Executor worker,Executor ui) {
        this.vault=vault; this.worker=worker; this.ui=ui;
    }
    void cancel() { requests.incrementAndGet(); }
    void load(Listener listener) {
        long request=requests.incrementAndGet();
        worker.execute(()->{
            if(request!=requests.get()) return;
            List<Row> rows=new ArrayList<>();
            boolean success=false;
            try {
                for(PasskeyCredential key:vault.listCredentials()) rows.add(new Row(key.getRpId(),key.getUserName(),
                        key.getCredentialId(),key.getCreatedAt(),key.getLastUsedAt(),key.isDeviceBound()));
                success=true;
            } catch(IOException ignored) { }
            final boolean completed=success;
            ui.execute(()->{
                if(request!=requests.get()) return;
                if(completed) listener.loaded(rows); else listener.failed();
            });
        });
    }
}
