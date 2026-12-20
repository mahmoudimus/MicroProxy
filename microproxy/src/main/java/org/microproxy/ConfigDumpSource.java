package org.microproxy;

import java.util.Map;

/**
 * A filters source with settings for the admin's {@code /config_dump}: the proxy's dump lists,
 * under {@code filter_configs}, each source in its filters that implements this, by class name,
 * with what {@link #configDump()} gives. Keep secrets out of it.
 */
public interface ConfigDumpSource {

    /**
     * The source's settings as the dump shows them: JSON values only (strings, numbers, booleans,
     * null, lists and maps with string keys).
     *
     * @return the settings, never null
     */
    Map<String, Object> configDump();
}
