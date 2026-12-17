/*
 *  Copyright 2026 Curity AB
 *
 *  Licensed under the Apache License, Version 2.0 (the "License");
 *  you may not use this file except in compliance with the License.
 *  You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 *  Unless required by applicable law or agreed to in writing, software
 *  distributed under the License is distributed on an "AS IS" BASIS,
 *  WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 *  See the License for the specific language governing permissions and
 *  limitations under the License.
 */

package io.curity.identityserver.plugin.idjag.it;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.testcontainers.DockerClientFactory;
import org.testcontainers.containers.GenericContainer;
import org.testcontainers.containers.output.Slf4jLogConsumer;
import org.testcontainers.containers.wait.strategy.Wait;
import org.testcontainers.images.builder.ImageFromDockerfile;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.List;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assumptions.assumeTrue;

/**
 * A Curity Identity Server container with the plugin built by this project installed, shared by all integration
 * tests in the JVM. Testcontainers removes it when the JVM exits.
 *
 * <p>Inputs, as system properties or environment variables:
 * <ul>
 *     <li>{@code curity.image} / {@code CURITY_IMAGE}: base image, default
 *     {@code curity.azurecr.io/curity/idsvr:latest}. A {@code latest} tag is always pulled again.</li>
 *     <li>{@code curity.license.file} / {@code CURITY_LICENSE_FILE}: license JSON file, default
 *     {@code license.json} in the project directory. Tests are skipped when there is none.</li>
 * </ul>
 */
final class CurityContainer
{
    /** The base URL in the test configuration, and so in every URL the server returns. */
    static final String CONFIGURED_BASE_URL = "http://localhost:8443";

    private static final Logger _logger = LoggerFactory.getLogger(CurityContainer.class);

    private static final String DEFAULT_IMAGE = "curity.azurecr.io/curity/idsvr:latest";
    private static final Path PROJECT_DIR = Path.of(System.getProperty("project.basedir", ".")).toAbsolutePath();
    private static final Path TARGET_DIR = PROJECT_DIR.resolve("target");
    private static final String PLUGIN_DIR = "/opt/idsvr/usr/share/plugins/id-jag/";

    private static GenericContainer<?> _container;

    private CurityContainer()
    {
    }

    /**
     * Starts the container on first use and returns the base URL it can be reached on from the tests.
     */
    static synchronized String baseUrl()
    {
        if (_container == null)
        {
            _container = start();
        }

        return "http://" + _container.getHost() + ":" + _container.getMappedPort(8443);
    }

    static synchronized String logs()
    {
        return _container == null ? "" : _container.getLogs();
    }

    private static GenericContainer<?> start()
    {
        assumeTrue(DockerClientFactory.instance().isDockerAvailable(), "Docker is not available");

        Path license = licenseFile();
        assumeTrue(Files.isReadable(license), "No Curity license at " + license
                + ". Set CURITY_LICENSE_FILE or place license.json in the project directory.");

        String baseImage = setting("curity.image", "CURITY_IMAGE", DEFAULT_IMAGE);
        List<Path> pluginJars = pluginJars();

        ImageFromDockerfile image = new ImageFromDockerfile("idjag-token-procedure-it", true)
                .withFileFromPath("license.json", license)
                .withFileFromClasspath("idjag-test-config.xml", "curity/idjag-test-config.xml");

        StringBuilder dockerfile = new StringBuilder()
                .append("FROM ").append(baseImage).append('\n')
                .append("COPY --chown=idsvr:idsvr idjag-test-config.xml /opt/idsvr/etc/init/\n")
                .append("COPY --chown=idsvr:idsvr license.json /opt/idsvr/etc/init/license/license.json\n");

        for (Path jar : pluginJars)
        {
            String name = jar.getFileName().toString();
            image.withFileFromPath("plugin/" + name, jar);
            dockerfile.append("COPY --chown=idsvr:idsvr plugin/").append(name).append(' ')
                    .append(PLUGIN_DIR).append('\n');
        }

        image.withFileFromString("Dockerfile", dockerfile.toString());

        if (baseImage.endsWith(":latest") || !baseImage.contains(":"))
        {
            image.withBuildImageCmdModifier(cmd -> cmd.withPull(true));
        }

        _logger.info("Starting {} with plugin jars {}", baseImage, pluginJars);

        GenericContainer<?> container = new GenericContainer<>(image)
                // The password triggers the unattended installation, which loads etc/init.
                .withEnv("PASSWORD", "Password1")
                .withExposedPorts(8443)
                .withLogConsumer(new Slf4jLogConsumer(LoggerFactory.getLogger("idsvr")).withSeparateOutputStreams())
                .waitingFor(Wait.forHttp("/oauth/v2/oauth-anonymous/.well-known/openid-configuration")
                        .forPort(8443)
                        .forStatusCode(200)
                        .withStartupTimeout(Duration.ofMinutes(4)));

        container.start();
        return container;
    }

    private static List<Path> pluginJars()
    {
        Path dependencies = TARGET_DIR.resolve("id-jag-token-procedure");

        try (Stream<Path> own = Files.list(TARGET_DIR); Stream<Path> deps = Files.list(dependencies))
        {
            List<Path> jars = Stream.concat(
                    own.filter(path -> path.getFileName().toString().matches("id-jag-token-procedure-.*\\.jar")),
                    deps.filter(path -> path.toString().endsWith(".jar")))
                    .toList();

            if (jars.stream().noneMatch(path -> path.getParent().equals(TARGET_DIR)))
            {
                throw new IllegalStateException("The plugin jar is missing in " + TARGET_DIR);
            }

            return jars;
        }
        catch (IOException e)
        {
            throw new IllegalStateException("The plugin is not packaged. Run the integration tests with "
                    + "'mvn verify -Pintegration-tests'.", e);
        }
    }

    private static Path licenseFile()
    {
        String configured = setting("curity.license.file", "CURITY_LICENSE_FILE", null);
        return configured == null ? PROJECT_DIR.resolve("license.json") : Path.of(configured);
    }

    private static String setting(String property, String environmentVariable, String defaultValue)
    {
        String value = System.getProperty(property);

        if (value == null || value.isBlank())
        {
            value = System.getenv(environmentVariable);
        }

        return value == null || value.isBlank() ? defaultValue : value;
    }
}
