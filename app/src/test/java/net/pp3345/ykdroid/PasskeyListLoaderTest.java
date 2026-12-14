package net.pp3345.ykdroid;

import org.junit.Test;
import java.io.IOException;
import java.util.ArrayDeque;
import java.util.Collections;
import java.util.List;
import java.util.Queue;
import java.util.concurrent.Executor;
import net.pp3345.ykdroid.fido.PasskeyCredential;
import net.pp3345.ykdroid.fido.PasskeyVault;
import static org.junit.Assert.*;
import static org.mockito.Mockito.*;

public class PasskeyListLoaderTest {
    private static class Tasks implements Executor {
        final Queue<Runnable> tasks=new ArrayDeque<>();
        public void execute(Runnable task) { tasks.add(task); }
        void drain() { while(!tasks.isEmpty()) tasks.remove().run(); }
    }
    private static class Result implements PasskeyListLoader.Listener {
        List<PasskeyListLoader.Row> rows; int failures;
        public void loaded(List<PasskeyListLoader.Row> value) { rows=value; }
        public void failed() { failures++; }
    }
    @Test public void loadNeverReadsVaultOnCallingThreadAndOnlyDeliversDisplayFields() throws Exception {
        PasskeyVault vault=mock(PasskeyVault.class); PasskeyCredential key=mock(PasskeyCredential.class);
        when(key.getRpId()).thenReturn("example.com"); when(key.getUserName()).thenReturn("alice");
        when(key.getCredentialId()).thenReturn(new byte[32]);
        when(key.getCreatedAt()).thenReturn(1700000000000L); when(key.getLastUsedAt()).thenReturn(1700000010000L);
        when(key.isDeviceBound()).thenReturn(true);
        when(vault.listCredentials()).thenReturn(Collections.singletonList(key));
        Tasks worker=new Tasks(),ui=new Tasks(); PasskeyListLoader loader=new PasskeyListLoader(vault,worker,ui); Result result=new Result();
        loader.load(result); verify(vault,never()).listCredentials(); assertNull(result.rows);
        worker.drain(); verify(vault).listCredentials(); assertNull(result.rows);
        ui.drain(); assertEquals("example.com",result.rows.get(0).website); assertEquals("alice",result.rows.get(0).account);
        assertEquals(1700000000000L,result.rows.get(0).createdAt); assertEquals(1700000010000L,result.rows.get(0).lastUsedAt);
        assertTrue(result.rows.get(0).deviceBound);
        verify(key).getRpId(); verify(key).getUserName(); verify(key).getCredentialId(); verify(key).getCreatedAt(); verify(key).getLastUsedAt();
        verify(key).isDeviceBound(); verifyNoMoreInteractions(key);
    }
    @Test public void lockingOrLeavingScreenDropsAResultAlreadyWaitingForUi() throws Exception {
        PasskeyVault vault=mock(PasskeyVault.class); when(vault.listCredentials()).thenReturn(Collections.emptyList());
        Tasks worker=new Tasks(),ui=new Tasks(); PasskeyListLoader loader=new PasskeyListLoader(vault,worker,ui); Result result=new Result();
        loader.load(result); worker.drain(); loader.cancel(); ui.drain(); assertNull(result.rows); assertEquals(0,result.failures);
        loader.load(result); loader.cancel(); worker.drain(); ui.drain(); verify(vault,times(1)).listCredentials();
    }
    @Test public void newestSearchWinsAndStaleFailuresCannotReplaceIt() throws Exception {
        PasskeyVault vault=mock(PasskeyVault.class);
        when(vault.listCredentials()).thenThrow(new IOException("Locked")).thenReturn(Collections.emptyList());
        Tasks worker=new Tasks(),ui=new Tasks(); PasskeyListLoader loader=new PasskeyListLoader(vault,worker,ui);
        Result old=new Result(),latest=new Result(); loader.load(old); worker.drain();
        loader.load(latest); worker.drain(); ui.drain();
        assertEquals(0,old.failures); assertNull(old.rows); assertNotNull(latest.rows); assertEquals(0,latest.failures);
    }
}
