require 'test_plugin_helper'

module ForemanRhCloud
  module ProxyApiAuthenticationChecks
    extend ActiveSupport::Concern

    included do
      setup do
        @routes = Katello::Engine.routes
        Setting[:restrict_registered_smart_proxies] = true
        User.current = nil
        reset_api_credentials
        @controller.stubs(:auth_smart_proxy).returns(false)
      end

      test 'missing credentials return an authentication error' do
        get :index

        assert_response :unauthorized
        assert_template 'api/v2/errors/unauthorized'
      end

      test 'valid Basic credentials use normal user authentication' do
        set_basic_auth(users(:apiadmin), 'secret')

        get :index, params: { search: 'id = 0' }

        assert_response :success
        assert_equal users(:apiadmin).id, session[:user]
      end

      [false, true].each do |send_credentials|
        test "expired sessions are cleared before authentication with credentials supplied: #{send_credentials}" do
          set_basic_auth(users(:apiadmin), 'secret') if send_credentials
          @controller.expects(:authenticate).never
          @controller.expects(:authorized).never
          @controller.expects(:update_activity_time).never

          get :index, session: { user: users(:apiadmin).id, expires_at: 5.minutes.ago.to_i }

          assert_response :unauthorized
          assert_nil session[:user]
          assert_nil session[:expires_at]
        end
      end

      test 'valid users without permissions receive an authorization error' do
        @controller.stubs(:authorized).returns(false)

        get :index, session: { user: users(:apiadmin).id, expires_at: 1.minute.from_now.to_i }

        assert_response :forbidden
      end

      test 'registered proxies can list resources without user credentials' do
        @controller.stubs(:auth_smart_proxy).returns(true)

        # Keep authentication checks independent of repository backend configuration.
        get :index, params: { search: 'id = 0' }

        assert_response :success
      end
    end
  end

  class OrganizationsProxyApiTest < ActionController::TestCase
    tests Katello::Api::V2::OrganizationsController
    include ProxyApiAuthenticationChecks

    test 'registered proxies can download certificates after taxonomy lookup' do
      organization = Organization.first
      @controller.stubs(:auth_smart_proxy).returns(true)
      Organization.any_instance.expects(:generate_debug_cert_with_algorithms).returns(key: 'key', cert: 'certificate')

      get :download_debug_certificate, params: { id: organization.id }

      assert_response :success
      assert_equal "key\n\ncertificate", response.body
    end

    test 'proxy access is not granted to organization show' do
      @controller.expects(:auth_smart_proxy).never

      get :show, params: { id: Organization.first.id }

      assert_response :unauthorized
    end
  end

  class RepositoriesProxyApiTest < ActionController::TestCase
    tests Katello::Api::V2::RepositoriesController
    include ProxyApiAuthenticationChecks

    test 'proxy identity is established before product lookup' do
      @controller.stubs(:auth_smart_proxy).returns(true)
      @controller.expects(:find_product).with { User.current&.admin? }

      get :index, params: { search: 'id = 0' }

      assert_response :success
    end
  end
end
