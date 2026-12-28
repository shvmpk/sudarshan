package com.shvmpk.sudarshan.integration.support;

import java.io.BufferedReader;
import java.io.BufferedWriter;
import java.io.IOException;
import java.io.InputStreamReader;
import java.io.OutputStreamWriter;
import java.io.UncheckedIOException;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Minimal in-process SMTP listener for integration tests that need to verify Keycloak
 * email delivery (for example required-actions invitations) without adding a mail server
 * container or external dependency.
 *
 * <p>
 * Captures envelopes and message data in memory; nothing is written to logs or disk so
 * test-only recipient data and links stay out of output.
 * </p>
 */
public final class MiniSmtpServer implements AutoCloseable {

	private static final Pattern ADDRESS_PATTERN = Pattern.compile("<([^>]*)>");

	private final ServerSocket serverSocket;

	private final ExecutorService connections;

	private final Thread acceptThread;

	private final BlockingQueue<CapturedMail> messages = new LinkedBlockingQueue<>();

	private final AtomicBoolean running = new AtomicBoolean(true);

	private MiniSmtpServer(ServerSocket serverSocket) {
		this.serverSocket = serverSocket;
		this.connections = Executors.newCachedThreadPool(runnable -> {
			Thread thread = new Thread(runnable, "mini-smtp-connection");
			thread.setDaemon(true);
			return thread;
		});
		this.acceptThread = new Thread(this::acceptLoop, "mini-smtp-accept");
		this.acceptThread.setDaemon(true);
		this.acceptThread.start();
	}

	public static MiniSmtpServer start() {
		try {
			ServerSocket socket = new ServerSocket(0, 50, InetAddress.getByName("0.0.0.0"));
			return new MiniSmtpServer(socket);
		}
		catch (IOException ex) {
			throw new UncheckedIOException("Unable to start test SMTP server", ex);
		}
	}

	public int port() {
		return this.serverSocket.getLocalPort();
	}

	public void clear() {
		this.messages.clear();
	}

	public CapturedMail awaitMessage(Duration timeout) throws InterruptedException {
		CapturedMail mail = this.messages.poll(timeout.toMillis(), TimeUnit.MILLISECONDS);
		if (mail == null) {
			throw new AssertionError("No SMTP message received within " + timeout);
		}
		return mail;
	}

	private void acceptLoop() {
		while (this.running.get()) {
			try {
				Socket socket = this.serverSocket.accept();
				this.connections.execute(() -> handle(socket));
			}
			catch (IOException ex) {
				if (this.running.get()) {
					throw new UncheckedIOException("Test SMTP accept failed", ex);
				}
			}
		}
	}

	private void handle(Socket socket) {
		try (socket) {
			socket.setSoTimeout(15_000);
			BufferedReader reader = new BufferedReader(
					new InputStreamReader(socket.getInputStream(), StandardCharsets.ISO_8859_1));
			BufferedWriter writer = new BufferedWriter(
					new OutputStreamWriter(socket.getOutputStream(), StandardCharsets.ISO_8859_1));
			write(writer, "220 localhost ESMTP MiniSmtpServer");
			String sender = "";
			List<String> recipients = new ArrayList<>();
			while (true) {
				String line = reader.readLine();
				if (line == null) {
					return;
				}
				String command = line.toUpperCase(Locale.ROOT);
				if (command.startsWith("EHLO")) {
					write(writer, "250-localhost");
					write(writer, "250-8BITMIME");
					write(writer, "250 SIZE 10485760");
				}
				else if (command.startsWith("HELO")) {
					write(writer, "250 localhost");
				}
				else if (command.startsWith("MAIL FROM:")) {
					sender = extractAddress(line.substring("MAIL FROM:".length()));
					recipients = new ArrayList<>();
					write(writer, "250 OK");
				}
				else if (command.startsWith("RCPT TO:")) {
					recipients.add(extractAddress(line.substring("RCPT TO:".length())));
					write(writer, "250 OK");
				}
				else if (command.equals("DATA")) {
					write(writer, "354 End data with <CR><LF>.<CR><LF>");
					StringBuilder data = new StringBuilder();
					String dataLine;
					while ((dataLine = reader.readLine()) != null && !".".equals(dataLine)) {
						if (dataLine.startsWith(".")) {
							dataLine = dataLine.substring(1);
						}
						if (data.length() > 0) {
							data.append('\n');
						}
						data.append(dataLine);
					}
					this.messages.add(new CapturedMail(sender, List.copyOf(recipients), data.toString()));
					write(writer, "250 OK");
				}
				else if (command.startsWith("RSET")) {
					sender = "";
					recipients = new ArrayList<>();
					write(writer, "250 OK");
				}
				else if (command.startsWith("NOOP")) {
					write(writer, "250 OK");
				}
				else if (command.startsWith("QUIT")) {
					write(writer, "221 Bye");
					return;
				}
				else {
					write(writer, "250 OK");
				}
			}
		}
		catch (IOException ex) {
			// A client disconnect while shutting down or after sending is expected.
		}
	}

	private static void write(BufferedWriter writer, String response) throws IOException {
		writer.write(response);
		writer.write("\r\n");
		writer.flush();
	}

	private static String extractAddress(String value) {
		Matcher matcher = ADDRESS_PATTERN.matcher(value);
		if (matcher.find()) {
			return matcher.group(1).trim();
		}
		return value.trim();
	}

	@Override
	public void close() {
		this.running.set(false);
		try {
			this.serverSocket.close();
		}
		catch (IOException ex) {
			// Best effort close.
		}
		this.acceptThread.interrupt();
		this.connections.shutdownNow();
	}

	/**
	 * Captured SMTP message envelope and payload.
	 *
	 * @param sender envelope sender address
	 * @param recipients envelope recipient addresses
	 * @param data raw message data without dot-stuffing or terminator
	 */
	public record CapturedMail(String sender, List<String> recipients, String data) {

	}

}
