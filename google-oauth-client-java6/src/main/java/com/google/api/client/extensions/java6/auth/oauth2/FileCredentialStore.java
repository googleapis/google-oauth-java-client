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
import java.io.FileOutputStream;
import java.io.IOException;
import java.nio.file.FileAlreadyExistsException;
import java.nio.file.Files;
import java.nio.file.Path;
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
 * <p>On POSIX filesystems, newly created credential files are created atomically with owner-only
 * ({@code rw-------}) permissions, and pre-existing credential files are restricted to owner-only
 * permissions before loading. On non-POSIX filesystems, permissions fall back to {@link
 * File#setReadable}, {@link File#setWritable}, and {@link File#setExecutable}.
 *
 * @since 1.11
 * @author Rafael Naufal
 * @deprecated (to be removed in the future) Use {@link FileDataStoreFactory} with {@link
 *     StoredCredential} instead, optionally using {@link #migrateTo(FileDataStoreFactory)} or
 *     {@link #migrateTo(DataStore)} to migrating an existing {@link FileCredentialStore}.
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

  private static final Set<PosixFilePermission> OWNER_READ_WRITE =
      EnumSet.of(PosixFilePermission.OWNER_READ, PosixFilePermission.OWNER_WRITE);

  /**
   * Creates or opens a file-backed credential store.
   *
   * <p>On POSIX filesystems, new files are created atomically with owner-only ({@code rw-------})
   * permissions and existing files are restricted to owner-only permissions before reading. On
   * non-POSIX filesystems, permissions fall back to {@link File#setReadable}, {@link
   * File#setWritable}, and {@link File#setExecutable}.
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
    // create new file atomically with owner-only permissions on POSIX (if necessary)
    Path path = file.toPath();
    if (!createFileWithOwnerOnlyPermissions(path)) {
      // Re-check symbolic link in case one was swapped in before createFile failed.
      if (isSymbolicLink(file) || Files.isSymbolicLink(path)) {
        throw new IOException("unable to use a symbolic link: " + file);
      }
      setExistingFilePermissionsToOwnerOnly(path);
      // load credentials from existing file
      loadCredentials(file);
    } else {
      // save the credentials to create a new file
      save();
    }
  }

  private boolean createFileWithOwnerOnlyPermissions(Path path) throws IOException {
    boolean isPosix = path.getFileSystem().supportedFileAttributeViews().contains("posix");
    try {
      if (isPosix) {
        Files.createFile(path, PosixFilePermissions.asFileAttribute(OWNER_READ_WRITE));
      } else {
        Files.createFile(path);
        setLegacyOwnerOnlyPermissions(path.toFile());
      }
      return true;
    } catch (FileAlreadyExistsException e) {
      return false;
    }
  }

  private void setExistingFilePermissionsToOwnerOnly(Path path) throws IOException {
    if (path.getFileSystem().supportedFileAttributeViews().contains("posix")) {
      Files.setPosixFilePermissions(path, OWNER_READ_WRITE);
    } else {
      setLegacyOwnerOnlyPermissions(path.toFile());
    }
  }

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

  private void save() throws IOException {
    FileOutputStream fos = new FileOutputStream(file);
    try {
      JsonGenerator generator = jsonFactory.createJsonGenerator(fos, Charsets.UTF_8);
      generator.serialize(credentials);
      generator.close();
    } finally {
      fos.close();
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
