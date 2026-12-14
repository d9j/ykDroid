package net.pp3345.ykdroid;

import android.content.Context;
import android.text.format.DateFormat;
import java.util.Date;

/** Format persisted UTC instants with the phone's locale, time zone, and clock preference. */
final class PasskeyDates {
    private PasskeyDates() { }
    static String describe(Context context, long createdAt, long lastUsedAt) {
        return context.getString(R.string.saved_created_at, date(context,createdAt)) + "\n" +
                context.getString(R.string.saved_last_used_at, lastUsedAt == 0
                        ? context.getString(R.string.saved_never_used) : date(context,lastUsedAt));
    }
    private static String date(Context context,long timestamp) {
        if(timestamp <= 0) return context.getString(R.string.saved_date_unknown);
        Date date=new Date(timestamp);
        return DateFormat.getDateFormat(context).format(date)+" "+DateFormat.getTimeFormat(context).format(date);
    }
}
