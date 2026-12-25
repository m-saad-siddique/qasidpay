import './mocks'; // must run before the app modules (fetch + preview phase)
import React from 'react';
import {AppRegistry} from 'react-native';
import App from '../App';

AppRegistry.registerComponent('QasidPay', () => App);
AppRegistry.runApplication('QasidPay', {rootTag: document.getElementById('root')});
