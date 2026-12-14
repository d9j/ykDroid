package net.pp3345.ykdroid;

import android.app.Activity;
import android.app.Application;

import org.junit.Before;
import org.junit.Test;

import static org.mockito.Mockito.clearInvocations;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.verifyNoMoreInteractions;
import static org.mockito.Mockito.when;

/** The recovery screens must not drive another activity's challenge-response connection. */
public class ConnectionManagerTest {

    private Activity owner;
    private Activity other;
    private Application application;
    private ConnectionManager manager;
    private ConnectionManager.YubiKeyConnectReceiver receiver;

    @Before
    public void setUp() {
        owner = mock(Activity.class);
        other = mock(Activity.class);
        application = mock(Application.class);
        receiver = mock(ConnectionManager.YubiKeyConnectReceiver.class);
        when(owner.getApplication()).thenReturn(application);
        manager = new ConnectionManager(owner);
        manager.waitForYubiKey(receiver);
        clearInvocations(owner, application);
    }

    @Test
    public void unrelatedActivityLifecycleDoesNotAccessOwnerOrApplication() {
        manager.onActivityCreated(other, null);
        manager.onActivityStarted(other);
        manager.onActivityResumed(other);
        manager.onActivityPaused(other);
        manager.onActivityStopped(other);
        manager.onActivitySaveInstanceState(other, null);
        manager.onActivityDestroyed(other);

        verifyNoInteractions(owner, other, application, receiver);
    }

    @Test
    public void stoppingOwnerBeforeRegisteringBroadcastReceiverIsSafe() {
        manager.onActivityStopped(owner);
        manager.onActivityStopped(owner);

        verifyNoInteractions(owner, application, receiver);
    }

    @Test
    public void unrelatedDestructionDoesNotUnregisterOwnersLifecycleCallbacks() {
        manager.onActivityDestroyed(other);
        verifyNoInteractions(owner, application);

        manager.onActivityDestroyed(owner);

        verify(owner).getApplication();
        verify(application).unregisterActivityLifecycleCallbacks(manager);
        verifyNoMoreInteractions(owner, application);
        verifyNoInteractions(receiver);
    }
}
