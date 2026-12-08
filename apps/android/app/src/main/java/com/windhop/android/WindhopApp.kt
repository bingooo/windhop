package com.windhop.android

import android.app.Application

class WindhopApp : Application() {
    override fun onCreate() {
        super.onCreate()
        WindhopController.init(this)
    }
}
