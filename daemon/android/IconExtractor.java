package net.vasak.os.connect;

import android.content.Context;
import android.content.pm.PackageManager;
import android.graphics.Bitmap;
import android.graphics.Canvas;
import android.graphics.drawable.Drawable;
import android.os.Looper;

import java.io.BufferedReader;
import java.io.File;
import java.io.FileOutputStream;
import java.io.InputStreamReader;
import java.lang.reflect.Method;

/**
 * Renderiza a PNG el icono de cada aplicacion de Android.
 *
 * No es una app instalada: el daemon la empuja al telefono y la corre con
 * `app_process`. Lee nombres de paquete por stdin (uno por linea) y escribe
 * `<outDir>/<package>.png`; imprime el paquete en stdout cuando lo logra, o
 * `ERR <package> <motivo>` si falla uno solo.
 *
 * Dibuja el Drawable que entrega `PackageManager.getApplicationIcon`, que ya
 * resuelve el icono adaptativo real, sobre un Bitmap. Asi el PNG sale con el
 * icono de verdad y no con una aproximacion, que es lo unico que se puede sacar
 * del APK sin componer las capas del icono adaptativo a mano.
 *
 * Para compilarlo a dex: `android/build.sh`.
 */
public final class IconExtractor {
    public static void main(String[] args) {
        try {
            run(args);
        } catch (Throwable t) {
            System.err.println("FATAL " + t);
            System.exit(1);
        }
    }

    private static void run(String[] args) throws Exception {
        String outDir = args.length > 0 ? args[0] : "/data/local/tmp/vasak-icons";
        int size = args.length > 1 ? Integer.parseInt(args[1]) : 128;
        new File(outDir).mkdirs();

        // El hilo de `app_process` no tiene Looper, y el constructor de
        // `ActivityThread` crea un Handler, que lo exige: hay que prepararlo.
        if (Looper.myLooper() == null) {
            Looper.prepareMainLooper();
        }

        // `ActivityThread` es API oculta: no esta en android.jar, asi que se
        // toma por reflexion. De el sale un Context del sistema con
        // PackageManager, suficiente para leer el icono de cualquier app.
        Class<?> activityThreadClass = Class.forName("android.app.ActivityThread");
        Method systemMain = activityThreadClass.getMethod("systemMain");
        Object activityThread = systemMain.invoke(null);
        Method getSystemContext = activityThreadClass.getMethod("getSystemContext");
        Context context = (Context) getSystemContext.invoke(activityThread);
        PackageManager packageManager = context.getPackageManager();

        BufferedReader reader = new BufferedReader(new InputStreamReader(System.in));
        String pkg;
        while ((pkg = reader.readLine()) != null) {
            pkg = pkg.trim();
            if (pkg.isEmpty()) {
                continue;
            }
            try {
                Drawable icon = packageManager.getApplicationIcon(pkg);
                Bitmap bitmap = Bitmap.createBitmap(size, size, Bitmap.Config.ARGB_8888);
                Canvas canvas = new Canvas(bitmap);
                icon.setBounds(0, 0, size, size);
                icon.draw(canvas);
                FileOutputStream out = new FileOutputStream(new File(outDir, pkg + ".png"));
                try {
                    bitmap.compress(Bitmap.CompressFormat.PNG, 100, out);
                } finally {
                    out.close();
                }
                System.out.println(pkg);
            } catch (Throwable t) {
                System.out.println("ERR " + pkg + " " + t.getClass().getSimpleName());
            }
        }
    }
}
