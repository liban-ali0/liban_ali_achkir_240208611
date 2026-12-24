package tr.smartcity.legacy;

import java.nio.file.Path;

/**
 * Observer pattern, role Observer: anything that wants to react to a finished
 * change of a watched file subscribes to a {@link LegacyFileWatcher} through this interface.
 */
@FunctionalInterface
public interface FileEventObserver {
    /**
     * Called once per completed change (the file was created, rewritten or replaced and has
     * stopped changing). {@code modifiedMs} is the file's modification time in epoch milliseconds.
     */
    void onFile(Path file, long modifiedMs);
}
