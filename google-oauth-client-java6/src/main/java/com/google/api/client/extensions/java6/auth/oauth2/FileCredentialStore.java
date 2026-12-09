/*
 * Copyright (c) 2012 Google Inc.
 *
 * Licensed under the Apache License, Version 2.0 (the "License"); you may not use this file except
 * in compliance with the License. You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software distributed under the License
 * is distributed on an "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express
 * or implied. See the License for the specific language governing permissions and limitations under
 * the License.
 */

package com.google.api.client.extensions.java6.auth.oauth2;

import com.google.api.client.auth.oauth2.Credential;
import com.google.api.client.auth.oauth2.CredentialStore;
import com.google.api.client.auth.oauth2.StoredCredential;
import com.google.api.client.json.JsonFactory;
import com.google.api.client.json.JsonGenerator;
import com.google.api.client.util.Beta;
import com.google.api.client.util.Charsets;
import com.google.api.client.util.Preconditions;
import com.google.api.client.util.store.DataStore;
import com.google.api.client.util.store.FileDataStoreFactory;
import java.io.File;
import java.io.FileInputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.nio.file.FileAlreadyExistsException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.PosixFilePermission;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.EnumSet;
import java.util.Set;
import java.util.concurrent.locks.Lock;
import java.util.concurrent.locks.ReentrantLock;
import java.util.logging.Logger;

/**
 * {@link Beta} <br>
 * Thread-safe file implementation of a credential store.
 *
 * <p>This class is deprecated. Prefer {@link com.google.api.client.util.store.FileDataStoreFactory}
 * (from the {@code com.google.http-client:google-http-client} library in the {@code
 * googleapis/google-http-java-client} repository) together with {@link StoredCredential}. Existing
 * credential files can be migrated using {@link #migrateTo(FileDataStoreFactory)} or {@link
 * #migrateTo(DataStore)}.
 *
 * <p>File permission behavior depends on the underlying filesystem:
 *
 * <ul>
 *   <li>On POSIX filesystems (Linux, macOS, and other Unix systems whose filesystem supports the
 *       {@code "posix"} file attribute view), newly created credential files are created atomically
 *       with owner-only ({@code rw-------}) permissions, and pre-existing files are restricted to
 *       owner-only permissions before loading.
 *   <li>On non-POSIX filesystems (such as Windows NTFS or FAT32), POSIX attributes are unavailable.
 *       This class falls back to creating the file first and then calling {@link File#setReadable},
 *       {@link File#setWritable}, and {@link File#setExecutable}. Those {@link File} calls are not
 *       atomic and do not configure Windows NTFS ACLs, so permissions may remain broader than
 *       owner-only on Windows or other non-POSIX filesystems. Callers that require owner-only
 *       enforcement on Windows should migrate to {@link
 *       com.google.api.client.util.store.FileDataStoreFactory} in {@code
 *       com.google.http-client:google-http-client}, which explicitly sets Windows NTFS ACLs.
 * </ul>
 *
 * @since 1.11
 * @author Rafael Naufal
 * @deprecated (to be removed in the future) Use {@link
 *     com.google.api.client.util.store.FileDataStoreFactory} (provided by {@code
 *     com.google.http-client:google-http-client} in {@code googleapis/google-http-java-client})
 *     with {@link StoredCredential} instead, optionally calling {@link
 *     #migrateTo(FileDataStoreFactory)} or {@link #migrateTo(DataStore)} to migrate an existing
 *     {@link FileCredentialStore}.
 */
@Deprecated
@Beta
public class FileCredentialStore implements CredentialStore {

  private static final Logger LOGGER = Logger.getLogger(FileCredentialStore.class.getName());

  /** Json factory for serializing user credentials. */
  private final JsonFactory jsonFactory;

  /** Lock on access to the store. */
  private final Lock lock = new ReentrantLock();

  /** User credentials repository. */
  private FilePersistedCredentials credentials = new FilePersistedCredentials();

  /** File to store user credentials. */
  private final File file;

  private static final boolean IS_WINDOWS = File.separatorChar == '\\';

  /** Owner-only POSIX permissions ({@code rw-------}, mode {@code 0600}) for credential files. */
  private static final Set<PosixFilePermission> OWNER_READ_WRITE =
      EnumSet.of(PosixFilePermission.OWNER_READ, PosixFilePermission.OWNER_WRITE);

  /**
   * Creates or opens a file-backed credential store.
   *
   * <p>On POSIX filesystems, new files are created atomically with owner-only ({@code rw-------})
   * permissions, and pre-existing files are restricted to owner-only permissions before reading. On
   * non-POSIX filesystems (such as Windows), this constructor falls back to {@link
   * File#setReadable}, {@link File#setWritable}, and {@link File#setExecutable}, which are not
   * atomic and do not configure Windows NTFS ACLs. Migrate to {@link
   * com.google.api.client.util.store.FileDataStoreFactory} in {@code
   * com.google.http-client:google-http-client} for Windows NTFS ACL support.
   *
   * @param file File to store user credentials
   * @param jsonFactory JSON factory to serialize user credentials
   * @throws IOException
   */
  public FileCredentialStore(File file, JsonFactory jsonFactory) throws IOException {
    this.file = Preconditions.checkNotNull(file);
    this.jsonFactory = Preconditions.checkNotNull(jsonFactory);
    // create parent directory (if necessary)
    File parentDir = file.getCanonicalFile().getParentFile();
    if (parentDir != null && !parentDir.exists() && !parentDir.mkdirs()) {
      throw new IOException("unable to create parent directory: " + parentDir);
    }
    // error if it is a symbolic link
    if (isSymbolicLink(file)) {
      throw new IOException("unable to use a symbolic link: " + file);
    }
    // Attempt to create the file first rather than checking existence separately. On POSIX
    // filesystems this creates a new file with 0600 permissions in one step.
    Path path = file.toPath();
    if (!createFileWithOwnerOnlyPermissions(path)) {
      validateExistingFile(path);
      // Restrict pre-existing files (for example, created by older versions with broader
      // permissions) to owner-only before loading credentials from them.
      setExistingFilePermissionsToOwnerOnly(path);
      // load credentials from existing file
      loadCredentials(file);
    } else {
      // Initialize the newly created empty file with an empty JSON credential store.
      save();
    }
  }

  /**
   * Returns whether the filesystem hosting {@code path} supports POSIX file permissions. Checking
   * the filesystem capability rather than OS names handles non-POSIX mounts (such as FAT32 or
   * custom {@link java.nio.file.FileSystem} providers) cleanly alongside Windows.
   */
  private static boolean isPosix(Path path) {
    return path.getFileSystem().supportedFileAttributeViews().contains("posix");
  }

  /**
   * Validates that an existing path is a regular file and not a symbolic link before modifying
   * permissions, reading, or writing. Rejecting non-regular files up front prevents stripping the
   * execute bit from a directory passed as the credential file.
   */
  private void validateExistingFile(Path path) throws IOException {
    // Re-check symbolic links (including broken symlinks via Files.isSymbolicLink).
    if (isSymbolicLink(file) || Files.isSymbolicLink(path)) {
      throw new IOException("unable to use a symbolic link: " + file);
    }
    if (!Files.isRegularFile(path, LinkOption.NOFOLLOW_LINKS)) {
      throw new IOException("unable to use a non-regular file: " + file);
    }
  }

  /**
   * Creates the credential file if it does not already exist, applying owner-only permissions at
   * creation time on POSIX filesystems.
   *
   * @return {@code true} if a new file was created, or {@code false} if the path already existed
   */
  private boolean createFileWithOwnerOnlyPermissions(Path path) throws IOException {
    try {
      if (isPosix(path)) {
        // Passing POSIX attributes to Files.createFile sets mode 0600 atomically in the open()
        // call, avoiding a window where the new file inherits the broader default umask.
        Files.createFile(path, PosixFilePermissions.asFileAttribute(OWNER_READ_WRITE));
      } else {
        // Non-POSIX filesystems (such as Windows NTFS or FAT32) throw
        // UnsupportedOperationException if POSIX file attributes are passed to createFile.
        // Fall back to creating the file and applying best-effort java.io.File permission flags.
        Files.createFile(path);
        setLegacyOwnerOnlyPermissions(path.toFile());
      }
      return true;
    } catch (FileAlreadyExistsException e) {
      // Files.createFile fails atomically when the path already exists (including symlinks),
      // signaling the caller to validate the existing path instead.
      return false;
    }
  }

  /**
   * Tightens permissions on a pre-existing credential file to owner-only on POSIX filesystems, or
   * falls back to legacy {@link File} permission methods on non-POSIX filesystems.
   */
  private void setExistingFilePermissionsToOwnerOnly(Path path) throws IOException {
    if (isPosix(path)) {
      Files.setPosixFilePermissions(path, OWNER_READ_WRITE);
    } else {
      setLegacyOwnerOnlyPermissions(path.toFile());
    }
  }

  /**
   * Best-effort fallback for non-POSIX filesystems. Clears group/other permission bits where
   * supported by the OS and ensures the owner can read and write the file. Does not configure
   * Windows NTFS ACLs.
   */
  private void setLegacyOwnerOnlyPermissions(File target) throws IOException {
    // disable access by other users if O/S allows it
    if (!target.setReadable(false, false)
        || !target.setWritable(false, false)
        || !target.setExecutable(false, false)) {
      LOGGER.warning("unable to change file permissions for everybody: " + target);
    }
    // set file permissions to readable and writable by user
    if (!target.setReadable(true) || !target.setWritable(true)) {
      throw new IOException("unable to set file permissions: " + target);
    }
  }

  /**
   * Returns whether the given file is a symbolic link.
   *
   * @throws IOException
   * @since 1.13
   */
  protected boolean isSymbolicLink(File file) throws IOException {
    if (IS_WINDOWS) {
      return false;
    }

    File canonical = file;
    if (file.getParent() != null) {
      canonical = new File(file.getParentFile().getCanonicalFile(), file.getName());
    }
    return !canonical.getCanonicalFile().equals(canonical.getAbsoluteFile());
  }

  @Override
  public void store(String userId, Credential credential) throws IOException {
    lock.lock();
    try {
      credentials.store(userId, credential);
      save();
    } finally {
      lock.unlock();
    }
  }

  @Override
  public void delete(String userId, Credential credential) throws IOException {
    lock.lock();
    try {
      credentials.delete(userId);
      save();
    } finally {
      lock.unlock();
    }
  }

  @Override
  public boolean load(String userId, Credential credential) {
    lock.lock();
    try {
      return credentials.load(userId, credential);
    } finally {
      lock.unlock();
    }
  }

  private void loadCredentials(File file) throws IOException {
    FileInputStream is = new FileInputStream(file);
    try {
      this.credentials = this.jsonFactory.fromInputStream(is, FilePersistedCredentials.class);
    } finally {
      is.close();
    }
  }

  /**
   * Opens an existing credential file for overwriting without creating a new file.
   *
   * <p>Omitting {@link StandardOpenOption#CREATE} ensures {@link #save()} never silently creates a
   * missing file with default umask permissions. On POSIX filesystems, {@link
   * LinkOption#NOFOLLOW_LINKS} ensures the open fails if the path was replaced with a symbolic
   * link; it is omitted on non-POSIX filesystems such as Windows where it is unsupported.
   */
  private static OutputStream openForWrite(Path path) throws IOException {
    if (isPosix(path)) {
      return Files.newOutputStream(
          path,
          StandardOpenOption.WRITE,
          StandardOpenOption.TRUNCATE_EXISTING,
          LinkOption.NOFOLLOW_LINKS);
    }
    return Files.newOutputStream(
        path, StandardOpenOption.WRITE, StandardOpenOption.TRUNCATE_EXISTING);
  }

  /**
   * Persists the in-memory credentials to disk. If the backing file was deleted externally, it is
   * recreated with owner-only permissions before writing; symbolic links and non-regular files are
   * rejected.
   */
  private void save() throws IOException {
    Path path = file.toPath();
    if (isSymbolicLink(file) || Files.isSymbolicLink(path)) {
      throw new IOException("unable to use a symbolic link: " + file);
    }
    // Recreate the file atomically with owner-only permissions if it was removed externally, or
    // validate that the existing path is still a regular file before overwriting it.
    if (!createFileWithOwnerOnlyPermissions(path)) {
      validateExistingFile(path);
    }
    OutputStream os = openForWrite(path);
    try {
      JsonGenerator generator = jsonFactory.createJsonGenerator(os, Charsets.UTF_8);
      generator.serialize(credentials);
      generator.close();
    } finally {
      os.close();
    }
  }

  /**
   * Migrates to the new {@link FileDataStoreFactory} format.
   *
   * <p>Sample usage:
   *
   * <pre>{@code
   * public static FileDataStore migrate(FileCredentialStore credentialStore, File dataDirectory)
   * throws IOException {
   * FileDataStore dataStore = new FileDataStore(dataDirectory);
   * credentialStore.migrateTo(dataStore);
   * return dataStore;
   * }
   * }</pre>
   *
   * @param dataStoreFactory file data store factory
   * @throws IOException
   * @since 1.16
   */
  public final void migrateTo(FileDataStoreFactory dataStoreFactory) throws IOException {
    migrateTo(StoredCredential.getDefaultDataStore(dataStoreFactory));
  }

  /**
   * Migrates to the new format using {@link DataStore} of {@link StoredCredential}.
   *
   * @param credentialDataStore credential data store
   * @throws IOException
   * @since 1.16
   */
  public final void migrateTo(DataStore<StoredCredential> credentialDataStore) throws IOException {
    credentials.migrateTo(credentialDataStore);
  }
}
