/* Copyright (c) 2026 The Brave Authors. All rights reserved.
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this file,
 * You can obtain one at https://mozilla.org/MPL/2.0/. */

package app.passwordsforbrave.android.ui;

import app.passwordsforbrave.android.util.InsetsSupport;

import android.app.Activity;
import android.app.AlertDialog;
import android.content.Intent;
import android.os.Bundle;
import android.text.Editable;
import android.text.TextWatcher;
import android.view.View;
import android.view.WindowManager;
import android.widget.BaseAdapter;
import android.widget.EditText;
import android.widget.ListView;
import android.widget.TextView;
import android.widget.Toast;

import java.util.ArrayList;
import java.util.List;

import app.passwordsforbrave.android.R;
import app.passwordsforbrave.android.util.BiometricGate;
import app.passwordsforbrave.android.vault.VaultBridge;
import app.passwordsforbrave.android.vault.VaultEntry;

public class PasswordListActivity extends Activity {
  private final List<VaultEntry> mEntries = new ArrayList<>();
  private EntryAdapter mAdapter;
  private View mLockedBanner;

  @Override
  protected void onCreate(Bundle savedInstanceState) {
    super.onCreate(savedInstanceState);
    getWindow().setFlags(WindowManager.LayoutParams.FLAG_SECURE,
            WindowManager.LayoutParams.FLAG_SECURE);
    setContentView(R.layout.list_activity);
    InsetsSupport.apply(this);

    ListView listView = findViewById(android.R.id.list);
    mAdapter = new EntryAdapter();
    listView.setAdapter(mAdapter);
    listView.setOnItemClickListener((parent, view, position, id) -> {
      Intent intent = new Intent(this, EditEntryActivity.class);
      intent.putExtra(EditEntryActivity.EXTRA_PRIMARY_KEY,
              mEntries.get(position).primaryKey);
      startActivity(intent);
    });
    listView.setOnItemLongClickListener((parent, view, position, id) -> {
      confirmDelete(mEntries.get(position));
      return true;
    });

    mLockedBanner = findViewById(R.id.locked_banner);
    findViewById(R.id.btn_unlock).setOnClickListener(v -> unlock());

    EditText search = findViewById(R.id.search);
    search.addTextChangedListener(new TextWatcher() {
      @Override
      public void beforeTextChanged(CharSequence s, int start, int count,
                                    int after) {}

      @Override
      public void onTextChanged(CharSequence s, int start, int before,
                                int count) {}

      @Override
      public void afterTextChanged(Editable s) {
        refresh(s.toString());
      }
    });

    findViewById(R.id.btn_add).setOnClickListener(v ->
            startActivity(new Intent(this, EditEntryActivity.class)));
  }

  @Override
  protected void onResume() {
    super.onResume();
    refresh("");
  }

  private void unlock() {
    BiometricGate.unlock(this, new BiometricGate.Callback() {
      @Override
      public void onUnlocked() {
        refresh("");
      }

      @Override
      public void onFailed(String message) {
        if (!message.isEmpty()) {
          Toast.makeText(PasswordListActivity.this,
                  R.string.unlock_failed, Toast.LENGTH_SHORT).show();
        }
      }
    });
  }

  @Override
  protected void onActivityResult(int requestCode, int resultCode,
                                  android.content.Intent data) {
    super.onActivityResult(requestCode, resultCode, data);
    BiometricGate.handleResult(this, requestCode, resultCode,
        new BiometricGate.Callback() {
          @Override
          public void onUnlocked() {
            refresh("");
          }

          @Override
          public void onFailed(String message) {
            if (!message.isEmpty()) {
              Toast.makeText(PasswordListActivity.this,
                      R.string.unlock_failed, Toast.LENGTH_SHORT).show();
            }
          }
        });
  }

  private void refresh(String query) {
    mEntries.clear();
    VaultEntry[] entries =
            query.isEmpty() ? VaultBridge.list() : VaultBridge.search(query);
    for (VaultEntry entry : entries) {
      mEntries.add(entry);
    }
    mLockedBanner.setVisibility(
            VaultBridge.hasUnlockSession() ? View.GONE : View.VISIBLE);
    mAdapter.notifyDataSetChanged();
  }

  private void confirmDelete(VaultEntry entry) {
    new AlertDialog.Builder(this)
            .setTitle(entry.displayOrigin())
            .setMessage(R.string.delete)
            .setPositiveButton(R.string.delete, (dialog, which) -> {
              VaultBridge.remove(entry.primaryKey);
              refresh("");
            })
            .setNegativeButton(R.string.cancel, null)
            .show();
  }

  private class EntryAdapter extends BaseAdapter {
    @Override
    public int getCount() {
      return mEntries.size();
    }

    @Override
    public VaultEntry getItem(int position) {
      return mEntries.get(position);
    }

    @Override
    public long getItemId(int position) {
      return mEntries.get(position).primaryKey;
    }

    @Override
    public View getView(int position, View convertView, android.view.ViewGroup parent) {
      View view = convertView;
      if (view == null) {
        view = getLayoutInflater().inflate(R.layout.entry_item, parent, false);
      }
      VaultEntry entry = mEntries.get(position);
      ((TextView) view.findViewById(R.id.entry_title))
              .setText(entry.displayOrigin());
      ((TextView) view.findViewById(R.id.entry_subtitle))
              .setText(entry.username);
      return view;
    }
  }
}
